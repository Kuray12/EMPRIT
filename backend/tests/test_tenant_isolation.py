"""Cross-tenant isolation, at both the API layer and directly at the database (RLS) layer."""
import os
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from conftest import audit_rows, login, make_user, owner_engine

APP_URL = os.environ["EMPRIT_DATABASE_URL"]
app_engine = create_engine(APP_URL)


# ---------------------------------------------------------------- API layer

def test_admin_lists_only_own_tenant_users(tenant_a, tenant_b):
    from conftest import acting_superadmin

    admin_a = make_user(tenant_a, "company_admin")
    user_b = make_user(tenant_b, "security_analyst")
    c, _ = acting_superadmin(tenant_a)        # superadmin working inside organization A
    emails = {u["email"] for u in c.get("/api/v1/users?limit=200").json()["items"]}
    assert admin_a.email in emails
    assert user_b.email not in emails


def test_admin_cannot_read_or_modify_other_tenant_user(tenant_a, tenant_b):
    from conftest import acting_superadmin

    user_b = make_user(tenant_b, "security_analyst")
    c, _ = acting_superadmin(tenant_a)        # inside organization A, organization B's users are invisible (RLS)
    assert c.get(f"/api/v1/users/{user_b.id}").status_code == 404
    assert c.patch(f"/api/v1/users/{user_b.id}", json={"full_name": "pwned"}).status_code == 404
    assert c.post(f"/api/v1/users/{user_b.id}/suspend").status_code == 404
    with owner_engine.connect() as conn:
        row = conn.execute(text("SELECT full_name, status FROM users WHERE id = :u"), {"u": user_b.id}).one()
    assert row.full_name == "Test Person" and row.status == "active"


def test_client_supplied_tenant_id_is_rejected(tenant_a, tenant_b):
    admin_a = make_user(tenant_a, "company_admin")
    c = login(admin_a)
    r = c.post("/api/v1/users", json={"email": "plant@example.test", "full_name": "Plant", "role": "company_admin",
                                      "tenant_id": str(tenant_b)})
    assert r.status_code == 403
    assert c.get(f"/api/v1/users?tenant_id={tenant_b}").status_code == 403
    assert c.get(f"/api/v1/audit-events?tenant_id={tenant_b}").status_code == 403
    assert audit_rows("action = 'authz.cross_tenant_denied' AND actor_email = :e", e=admin_a.email)
    with owner_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM users WHERE email = 'plant@example.test'")).scalar() == 0


def test_admin_cannot_create_superadmin(tenant_a):
    c = login(make_user(tenant_a, "company_admin"))
    r = c.post("/api/v1/users", json={"email": "root@example.test", "full_name": "Root", "role": "superadmin"})
    assert r.status_code == 403


def test_audit_events_are_tenant_scoped(tenant_a, tenant_b):
    admin_a = make_user(tenant_a, "company_admin")
    admin_b = make_user(tenant_b, "company_admin")
    login(admin_b)  # generates tenant B audit events
    c = login(admin_a)
    events = c.get("/api/v1/audit-events?limit=200").json()["items"]
    assert events
    assert all(e["tenant_id"] == str(tenant_a) for e in events)
    assert admin_b.email not in {e["actor_email"] for e in events}


def test_superadmin_cross_tenant_access_is_audited(tenant_a, superadmin):
    make_user(tenant_a, "security_analyst")
    c = login(superadmin)
    r = c.get(f"/api/v1/users?tenant_id={tenant_a}")
    assert r.status_code == 200 and r.json()["items"]
    rows = audit_rows("action = 'platform.cross_tenant_access' AND actor_user_id = :u", u=superadmin.id)
    assert rows and rows[-1]["tenant_id"] == tenant_a
    assert rows[-1]["metadata"]["cross_tenant"] is True


def test_suspended_tenant_blocks_sign_in(tenant_a, superadmin):
    analyst = make_user(tenant_a, "security_analyst")
    session = login(analyst)
    sa = login(superadmin)
    from conftest import reauth

    reauth(sa, superadmin)
    assert sa.post(f"/api/v1/tenants/{tenant_a}/suspend").status_code == 200
    assert session.get("/api/v1/me").status_code == 401
    from conftest import new_client

    r = new_client().post("/api/v1/auth/login", json={"email": analyst.email, "password": analyst.password})
    assert r.status_code == 401


# ---------------------------------------------------------------- database (RLS) layer

def _as_app(scope: str, tenant: uuid.UUID | None):
    conn = app_engine.connect()
    trans = conn.begin()
    conn.execute(text("SELECT set_config('app.scope', :s, true), set_config('app.tenant_id', :t, true)"),
                 {"s": scope, "t": str(tenant) if tenant else ""})
    return conn, trans


def test_rls_without_context_sees_nothing(tenant_a):
    make_user(tenant_a, "security_analyst")
    with app_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM users")).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM tenants")).scalar() == 0
        assert conn.execute(text("SELECT count(*) FROM audit_events")).scalar() == 0


def test_rls_tenant_scope_sees_only_own_rows(tenant_a, tenant_b):
    make_user(tenant_a, "security_analyst")
    make_user(tenant_b, "security_analyst")
    conn, trans = _as_app("tenant", tenant_a)
    try:
        tenants = {r[0] for r in conn.execute(text("SELECT tenant_id FROM users"))}
        assert tenants == {tenant_a}
        assert conn.execute(text("SELECT count(*) FROM tenants WHERE id = :b"), {"b": tenant_b}).scalar() == 0
    finally:
        trans.rollback()
        conn.close()


def test_rls_blocks_writes_into_another_tenant(tenant_a, tenant_b):
    conn, trans = _as_app("tenant", tenant_a)
    try:
        with pytest.raises(DBAPIError):
            conn.execute(text("INSERT INTO users (tenant_id, email, full_name, role) "
                              "VALUES (:t, 'x@example.test', 'X', 'security_analyst')"), {"t": tenant_b})
    finally:
        trans.rollback()
        conn.close()


def test_rls_blocks_superadmin_creation_from_tenant_scope(tenant_a):
    conn, trans = _as_app("tenant", tenant_a)
    try:
        with pytest.raises(DBAPIError):
            conn.execute(text("INSERT INTO users (tenant_id, email, full_name, role) "
                              "VALUES (NULL, 'y@example.test', 'Y', 'superadmin')"))
    finally:
        trans.rollback()
        conn.close()


def test_rls_update_of_other_tenant_affects_zero_rows(tenant_a, tenant_b):
    victim = make_user(tenant_b, "security_analyst")
    conn, trans = _as_app("tenant", tenant_a)
    try:
        n = conn.execute(text("UPDATE users SET full_name = 'pwned' WHERE id = :u"), {"u": victim.id}).rowcount
        assert n == 0
    finally:
        trans.rollback()
        conn.close()
