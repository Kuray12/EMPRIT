import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from conftest import audit_rows, login, make_user, owner_engine, reauth

app_engine = create_engine(os.environ["EMPRIT_DATABASE_URL"])


@pytest.mark.parametrize("method,path,body", [
    ("get", "/api/v1/users", None),
    ("post", "/api/v1/users", {"email": "z@example.test", "full_name": "Z", "role": "security_analyst"}),
    ("get", "/api/v1/audit-events", None),
    ("get", "/api/v1/tenants", None),
    ("patch", "/api/v1/organization", {"name": "Renamed"}),
    ("get", "/api/v1/platform/health", None),
])
def test_analyst_forbidden_from_admin_functions(tenant_a, method, path, body):
    c = login(make_user(tenant_a, "security_analyst"))
    r = getattr(c, method)(path, **({"json": body} if body else {}))
    assert r.status_code == 403
    assert audit_rows("action = 'authz.denied' AND metadata->>'path' = :p", p=path)


def test_company_admin_cannot_reach_platform_functions(tenant_a):
    c = login(make_user(tenant_a, "company_admin"))
    assert c.get("/api/v1/tenants").status_code == 403
    assert c.post("/api/v1/audit-events/verify").status_code == 403
    assert c.get("/api/v1/platform/health").status_code == 403


def test_analyst_can_view_overview_and_org(tenant_a):
    c = login(make_user(tenant_a, "security_analyst"))
    ov = c.get("/api/v1/overview").json()
    assert ov["scope"] == "tenant"
    assert ov["security_rating"]["score"] is None  # never a fabricated score
    assert ov["security_rating"]["status"] == "insufficient_coverage"
    assert ov["identity_posture"] is None and ov["recent_activity"] is None
    assert c.get("/api/v1/organization").status_code == 403         # organization administration is Superadmin-only


def test_last_company_admin_cannot_be_removed(tenant_a, superadmin):
    admin = make_user(tenant_a, "company_admin")
    c = login(superadmin)
    assert c.post(f"/api/v1/users/{admin.id}/suspend").json()["detail"]["code"] == "last_admin"


def test_company_admin_cannot_administer_users_org_or_integrations(tenant_a):
    admin = make_user(tenant_a, "company_admin")
    analyst = make_user(tenant_a, "security_analyst")
    c = login(admin)
    assert c.get("/api/v1/users").status_code == 403
    assert c.post("/api/v1/users", json={"email": "x@example.test", "full_name": "X", "role": "security_analyst"}).status_code == 403
    assert c.post(f"/api/v1/users/{analyst.id}/suspend").status_code == 403
    assert c.patch("/api/v1/organization", json={"industry": "x"}).status_code == 403
    assert c.get("/api/v1/integrations").status_code == 403
    assert c.get("/api/v1/integrations/notifications").status_code == 403
    mods = {m["key"]: m["allowed"] for m in c.get("/api/v1/platform/modules").json()["items"]}
    assert not any(mods[k] for k in ("users", "organization", "integrations", "engines", "updates", "settings"))
    # tenant security configuration stays with the Company Administrator
    assert c.put("/api/v1/threat/profile", json={"sector": "Technology"}).status_code == 200
    assert c.put("/api/v1/report-branding", json={"display_name": "Acme"}).status_code == 200


def test_cannot_suspend_self(superadmin):
    c = login(superadmin)
    assert c.post(f"/api/v1/users/{superadmin.id}/suspend").status_code == 400


def test_audit_chain_verifies(superadmin):
    c = login(superadmin)
    r = c.post("/api/v1/audit-events/verify").json()
    assert r["valid"] is True and r["checked"] > 0


def test_audit_log_is_append_only_even_for_owner():
    login(make_user(None, "superadmin"))
    with owner_engine.connect() as conn:
        with pytest.raises(DBAPIError):
            conn.execute(text("UPDATE audit_events SET action = 'tampered' WHERE id = (SELECT min(id) FROM audit_events)"))
    with owner_engine.connect() as conn:
        with pytest.raises(DBAPIError):
            conn.execute(text("DELETE FROM audit_events"))
    with owner_engine.connect() as conn:
        with pytest.raises(DBAPIError):
            conn.execute(text("TRUNCATE audit_events"))


def test_app_role_cannot_write_audit_table_directly():
    with app_engine.connect() as conn:
        with pytest.raises(DBAPIError):
            conn.execute(text("INSERT INTO audit_events (event_id, occurred_at, action, result, prev_hash, hash) "
                              "VALUES (gen_random_uuid(), now(), 'forged', 'success', repeat('0',64), repeat('0',64))"))


def test_tamper_is_detected(superadmin):
    c = login(superadmin)
    # Simulate an attacker with DB superuser rights bypassing the trigger.
    admin_url = os.environ.get("EMPRIT_TEST_ADMIN_DATABASE_URL")
    if not admin_url:
        pytest.skip("admin connection not provided")
    eng = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with eng.connect() as conn:
        conn.execute(text("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete"))
        target, original = conn.execute(text("SELECT id, actor_email FROM audit_events ORDER BY id LIMIT 1")).one()
        conn.execute(text("UPDATE audit_events SET actor_email = 'someone-else@example.test' WHERE id = :i"), {"i": target})
    try:
        r = c.post("/api/v1/audit-events/verify").json()
        assert r["valid"] is False and r["first_invalid_id"] == target
    finally:
        with eng.connect() as conn:  # restore so later tests see an intact chain
            conn.execute(text("UPDATE audit_events SET actor_email = :o WHERE id = :i"), {"o": original, "i": target})
            conn.execute(text("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update_delete"))


def test_audit_export_is_itself_audited(tenant_a):
    admin = make_user(tenant_a, "company_admin")
    c = login(admin)
    r = c.get("/api/v1/audit-events/export?format=csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert audit_rows("action = 'audit.exported' AND actor_email = :e", e=admin.email)


def test_superadmin_tenant_lifecycle(superadmin):
    c = login(superadmin)
    r = c.post("/api/v1/tenants", json={"name": "Charlie Telecom", "slug": "charlie-telecom", "country": "ID"})
    assert r.status_code == 201, r.text
    tid = r.json()["id"]
    assert c.post("/api/v1/tenants", json={"name": "Dup", "slug": "charlie-telecom"}).status_code == 409
    r = c.post("/api/v1/users", json={"email": "ciso@charlie.test", "full_name": "Charlie CISO", "role": "company_admin", "tenant_id": tid})
    assert r.status_code == 201
    reauth(c, superadmin)
    assert c.request("DELETE", f"/api/v1/tenants/{tid}", json={"confirm_slug": "wrong"}).status_code == 422
    assert c.request("DELETE", f"/api/v1/tenants/{tid}", json={"confirm_slug": "charlie-telecom"}).status_code == 200
    with owner_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM users WHERE email = 'ciso@charlie.test'")).scalar() == 0
    # history survives the tenant
    assert audit_rows("action = 'tenant.deleted' AND target_id = :t", t=tid)


def test_ip_addresses_serialise_in_api_responses(tenant_a):
    """Regression: INET columns come back as ipaddress objects and must be rendered as strings."""
    from app import audit as audit_mod

    admin = make_user(tenant_a, "company_admin")
    c = login(admin)
    audit_mod.record_standalone(
        audit_mod.Actor(admin.id, admin.email, admin.role, "203.0.113.7", "pytest", "corr-ip-test"),
        "test.ip_render", tenant_id=tenant_a,
    )
    with owner_engine.connect() as conn:
        conn.execute(text("UPDATE sessions SET ip_address = '2001:db8::5' WHERE user_id = :u"), {"u": admin.id})
        conn.execute(text("UPDATE login_events SET ip_address = '198.51.100.9' WHERE user_id = :u"), {"u": admin.id})
    r = c.get("/api/v1/audit-events?action=test.ip_render")
    assert r.status_code == 200 and r.json()["items"][0]["source_ip"] == "203.0.113.7"
    assert c.get("/api/v1/audit-events/export?format=json").status_code == 200
    assert c.get("/api/v1/me/sessions").json()["items"][0]["ip_address"] == "2001:db8::5"
    assert c.get("/api/v1/me/login-history").json()["items"][0]["ip_address"] == "198.51.100.9"
