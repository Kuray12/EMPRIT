import pyotp

from conftest import PASSWORD, audit_rows, fresh_totp, login, make_user, new_client, owner_engine, reauth
from sqlalchemy import text


def test_password_alone_does_not_grant_access(tenant_a):
    u = make_user(tenant_a, "security_analyst")
    c = new_client()
    r = c.post("/api/v1/auth/login", json={"email": u.email, "password": PASSWORD})
    assert r.status_code == 200 and r.json() == {"next": "mfa"}
    r = c.get("/api/v1/me")
    assert r.status_code == 401
    assert r.json()["detail"]["code"] == "mfa_required"


def test_full_login_with_totp(tenant_a):
    u = make_user(tenant_a, "company_admin")
    c = login(u)
    me = c.get("/api/v1/me").json()
    assert me["user"]["email"] == u.email
    assert me["user"]["tenant_id"] == str(tenant_a)
    assert "tenant.scope.manage" in me["permissions"]
    assert "tenant.users.manage" not in me["permissions"]          # user administration is Superadmin-only


def test_wrong_password_is_generic_and_audited(tenant_a):
    u = make_user(tenant_a, "security_analyst")
    c = new_client()
    r1 = c.post("/api/v1/auth/login", json={"email": u.email, "password": "wrong-password-123"})
    r2 = c.post("/api/v1/auth/login", json={"email": "nobody@example.test", "password": "wrong-password-123"})
    assert r1.status_code == r2.status_code == 401
    assert r1.json() == r2.json()  # no account enumeration
    rows = audit_rows("action = 'auth.login.failure' AND actor_email = :e", e=u.email)
    assert rows and rows[-1]["metadata"]["reason"] == "bad_password"


def test_lockout_after_repeated_failures(tenant_a):
    u = make_user(tenant_a, "security_analyst")
    c = new_client()
    for _ in range(5):
        c.post("/api/v1/auth/login", json={"email": u.email, "password": "wrong-password-123"})
    r = c.post("/api/v1/auth/login", json={"email": u.email, "password": PASSWORD})
    assert r.status_code == 401  # locked even with the right password
    assert audit_rows("action = 'auth.account.locked' AND target_id = :t", t=str(u.id))


def test_totp_code_cannot_be_replayed(tenant_a):
    u = make_user(tenant_a, "security_analyst")
    code = fresh_totp(u)
    c1 = new_client()
    c1.post("/api/v1/auth/login", json={"email": u.email, "password": PASSWORD})
    assert c1.post("/api/v1/auth/mfa/verify", json={"code": code}).status_code == 200
    c2 = new_client()
    c2.post("/api/v1/auth/login", json={"email": u.email, "password": PASSWORD})
    r = c2.post("/api/v1/auth/mfa/verify", json={"code": code})
    assert r.status_code == 401 and r.json()["detail"]["code"] == "mfa_failed"


def test_mfa_failures_terminate_challenge(tenant_a):
    u = make_user(tenant_a, "security_analyst")
    c = new_client()
    c.post("/api/v1/auth/login", json={"email": u.email, "password": PASSWORD})
    codes = []
    for _ in range(5):
        codes.append(c.post("/api/v1/auth/mfa/verify", json={"code": "000000"}).json()["detail"]["code"])
    assert codes[-1] == "mfa_locked"
    assert c.post("/api/v1/auth/mfa/verify", json={"code": fresh_totp(u)}).status_code == 401


def test_session_token_rotates_after_mfa(tenant_a):
    u = make_user(tenant_a, "security_analyst")
    c = new_client()
    c.post("/api/v1/auth/login", json={"email": u.email, "password": PASSWORD})
    pre = dict(c.cookies)
    c.post("/api/v1/auth/mfa/verify", json={"code": fresh_totp(u)})
    post = dict(c.cookies)
    key = [k for k in post if "session" in k][0]
    assert pre[key] != post[key]


def test_logout_revokes_session(tenant_a):
    u = make_user(tenant_a, "security_analyst")
    c = login(u)
    assert c.post("/api/v1/auth/logout").status_code == 200
    assert c.get("/api/v1/me").status_code == 401


def test_csrf_required_for_state_changes(tenant_a):
    u = make_user(tenant_a, "security_analyst")
    c = new_client()
    del c.headers["X-CSRF-Token"]
    r = c.post("/api/v1/auth/login", json={"email": u.email, "password": PASSWORD})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "csrf_failed"


def test_reauth_required_for_sensitive_operation(tenant_a):
    from conftest import acting_superadmin

    target = make_user(tenant_a, "security_analyst")
    c, admin = acting_superadmin(tenant_a)
    # make the session's reauth timestamp stale
    with owner_engine.connect() as conn:
        conn.execute(text("UPDATE sessions SET reauth_at = now() - interval '1 hour' WHERE user_id = :u"), {"u": admin.id})
    r = c.post(f"/api/v1/users/{target.id}/reset-mfa")
    assert r.status_code == 403 and r.json()["detail"]["code"] == "reauth_required"
    reauth(c, admin)
    assert c.post(f"/api/v1/users/{target.id}/reset-mfa").status_code == 200


def test_suspended_user_session_is_terminated(tenant_a):
    from conftest import acting_superadmin

    analyst = make_user(tenant_a, "security_analyst")
    analyst_client = login(analyst)
    admin_client, _ = acting_superadmin(tenant_a)
    assert admin_client.post(f"/api/v1/users/{analyst.id}/suspend").status_code == 200
    assert analyst_client.get("/api/v1/me").status_code == 401


def test_recovery_code_is_single_use(tenant_a):
    from conftest import new_client as nc

    u = make_user(tenant_a, "security_analyst")
    c = login(u)
    reauth(c, u)
    codes = c.post("/api/v1/me/recovery-codes").json()["recovery_codes"]
    assert len(codes) == 10
    for expected in (200, 401):
        c2 = nc()
        c2.post("/api/v1/auth/login", json={"email": u.email, "password": PASSWORD})
        assert c2.post("/api/v1/auth/mfa/verify", json={"recovery_code": codes[0]}).status_code == expected


def test_secrets_never_reach_audit_log(tenant_a):
    u = make_user(tenant_a, "security_analyst")
    login(u)
    with owner_engine.connect() as conn:
        dump = conn.execute(text("SELECT string_agg(row_to_json(a)::text, '\n') FROM audit_events a")).scalar()
    assert PASSWORD not in dump
    assert u.totp_secret not in dump


def test_dev_mfa_bypass_refused_outside_development(monkeypatch):
    import pytest as _pytest
    from pydantic import ValidationError
    from app.config import Settings

    monkeypatch.setenv("EMPRIT_DEV_SKIP_MFA", "true")
    monkeypatch.setenv("EMPRIT_ENV", "production")
    with _pytest.raises(ValidationError):
        Settings()
    monkeypatch.setenv("EMPRIT_ENV", "development")
    assert Settings().dev_skip_mfa is True
