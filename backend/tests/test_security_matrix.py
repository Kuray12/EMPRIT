"""Phase 8: automated security tests over EVERY API route, derived from the code itself.

* unauthenticated access is refused on every non-public route;
* the permission each route requires (read from its ``require(P.X)`` dependency) is enforced for every role:
  a role without it gets 403, never data;
* every state-changing route enforces CSRF for cookie sessions;
* no route answers 5xx to garbage input for any role (robustness / information leakage);
* every table holding tenant data has row-level security with a policy, and the runtime role cannot bypass it.
"""
import uuid

import pytest
from fastapi.routing import APIRoute
from sqlalchemy import text

from conftest import login, make_user, new_client, owner_engine

PUBLIC = {
    ("GET", "/api/health"), ("GET", "/api/health/ready"), ("GET", "/api/v1/auth/csrf"), ("POST", "/api/v1/auth/login"), ("POST", "/api/v1/auth/logout"),
    ("POST", "/api/v1/auth/activation/inspect"), ("POST", "/api/v1/auth/activation/complete"),
    ("POST", "/api/v1/auth/password/forgot"), ("POST", "/api/v1/auth/password/reset"), ("POST", "/api/v1/auth/password/reset/inspect"),
    ("GET", "/api/v1/auth/session"),
    ("GET", "/api/v1/branding"), ("GET", "/api/v1/branding/logo"),  # white-label brand for the sign-in page
}
# routes reachable while signing in (pending MFA) - guarded by the pending session, not a permission
PENDING_OK_PREFIX = ("/api/v1/auth/mfa", "/api/v1/auth/reauth")


def routes():
    from app.main import app

    def flatten(items):
        for r in items:
            inner = getattr(r, "original_router", None)        # FastAPI >= 0.16x wraps included routers
            if inner is not None:
                yield from flatten(inner.routes)
            else:
                yield r

    out = []
    for r in flatten(app.routes):
        if isinstance(r, APIRoute) and r.path.startswith("/api/"):
            for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
                out.append((m, r.path, r))
    return out


def required_permission(route) -> str | None:
    """The P value captured by a ``require(P.X)`` dependency of the route (None if not permission-gated)."""
    from app.permissions import P

    stack = list(route.dependant.dependencies)
    while stack:
        d = stack.pop()
        for cell in getattr(d.call, "__closure__", None) or ():
            if isinstance(cell.cell_contents, P):
                return cell.cell_contents.value
        stack.extend(d.dependencies)
    return None


def fill(path: str) -> str:
    import re

    return re.sub(r"\{[^}]+\}", lambda m: "1" if m.group(0) in ("{nid}", "{job_id}") else str(uuid.uuid4()), path)


def call(client, method: str, path: str):
    url = fill(path)
    if method == "GET":
        return client.get(url)
    if method == "DELETE":
        return client.request("DELETE", url, json={})
    return client.request(method, url, json={})


ALL = routes()


def test_route_inventory_is_complete():
    assert len(ALL) > 150
    gated = [(m, p) for m, p, r in ALL if required_permission(r)]
    assert len(gated) > 120


def test_every_non_public_route_requires_authentication():
    c = new_client()
    leaks = []
    for method, path, _ in ALL:
        if (method, path) in PUBLIC or path.startswith(PENDING_OK_PREFIX) or path == "/api/health":
            continue
        r = call(c, method, path)
        if r.status_code not in (401, 403):
            leaks.append((method, path, r.status_code))
    assert leaks == []


@pytest.mark.parametrize("role", ["security_analyst", "company_admin"])
def test_permission_matrix_is_enforced_for_every_route(role, tenant_a):
    from app.permissions import has_permission

    c = login(make_user(tenant_a, role))
    wrong = []
    for method, path, route in ALL:
        perm = required_permission(route)
        if perm is None:
            continue
        from app.permissions import P

        allowed = has_permission(role, P(perm))
        r = call(c, method, path)
        if not allowed and r.status_code != 403:
            wrong.append((method, path, perm, r.status_code))
        if r.status_code >= 500:
            wrong.append((method, path, perm, r.status_code, r.text[:200]))
    assert wrong == []


def test_superadmin_never_gets_server_errors_on_garbage_input(superadmin):
    c = login(superadmin)
    errors = []
    for method, path, _ in ALL:
        if path in ("/api/v1/auth/logout",) or (method == "POST" and path.endswith("/context")):
            continue
        r = call(c, method, path)
        if r.status_code >= 500:
            errors.append((method, path, r.status_code, r.text[:200]))
    assert errors == []


def test_every_state_changing_route_enforces_csrf(tenant_a):
    c = login(make_user(tenant_a, "company_admin"))
    del c.headers["X-CSRF-Token"]
    missing = []
    for method, path, _ in ALL:
        if method == "GET":
            continue
        r = call(c, method, path)
        if not (r.status_code == 403 and r.json().get("detail", {}).get("code") == "csrf_failed"):
            missing.append((method, path, r.status_code))
    assert missing == []


def test_every_tenant_table_has_row_level_security():
    with owner_engine.connect() as c:
        tables = c.execute(text("""
            SELECT c.relname, c.relrowsecurity,
                   (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid) AS policies
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind = 'r'
              AND EXISTS (SELECT 1 FROM information_schema.columns col
                          WHERE col.table_schema = 'public' AND col.table_name = c.relname AND col.column_name = 'tenant_id')""")).all()
        unprotected = [t.relname for t in tables if not t.relrowsecurity or t.policies == 0]
        role = c.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'emprit_app'")).one()
        owns = c.execute(text("SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tableowner = 'emprit_app'")).scalar()
    assert len(tables) >= 30
    assert unprotected == []
    assert role.rolsuper is False and role.rolbypassrls is False and owns == 0     # RLS cannot be bypassed by the runtime role


def test_rls_blocks_cross_tenant_reads_and_writes_at_the_database(tenant_a, tenant_b):
    """Even a query that forgets its tenant filter only sees the current tenant."""
    from app.db import scoped_tx
    from test_validation import make_finding

    fb = make_finding(tenant_b)
    with scoped_tx("tenant", tenant_a) as db:
        assert db.execute(text("SELECT count(*) FROM findings WHERE id = :i"), {"i": fb}).scalar() == 0
        assert db.execute(text("UPDATE findings SET title = 'x' WHERE id = :i"), {"i": fb}).rowcount == 0
        with pytest.raises(Exception):
            db.execute(text("INSERT INTO findings (tenant_id, dedupe_key, rule_id, location, title, category, severity, confidence, risk_score, status, source_engine) "
                            "VALUES (:t, 'k', 'r', 'l', 't', 'web', 'low', 'firm', 1, 'open', 'x')"), {"t": tenant_b})
