"""Phase 7: reports, integrity, schedules, branding, API keys, webhooks, events, audit retention & PDF, engine manager, RBAC."""
import hashlib
import hmac
import io
import json
import threading
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from sqlalchemy import text

from conftest import audit_rows, login, make_user, new_client, owner_engine
from test_validation import make_finding


def run_reports():
    from app.reports.service import claim_next, generate

    out = []
    while (rid := claim_next()) is not None:
        out.append(generate(rid))
    return out


def test_report_generation_download_isolation_and_integrity(tenant_a, tenant_b):
    make_finding(tenant_a, severity="critical")
    analyst = login(make_user(tenant_a, "security_analyst"))
    cat = analyst.get("/api/v1/reports/catalog").json()
    assert {c["key"] for c in cat["categories"]} >= {"attack_surface", "vulnerability", "ransomware", "brand", "phishing", "threat_intel",
                                                     "rating", "executive", "unified"}
    r = analyst.post("/api/v1/reports", json={"category": "unified", "period_days": 30, "compare": True})
    assert r.status_code == 202, r.text
    rid = r.json()["id"]
    assert run_reports() == ["ready"]
    rep = analyst.get(f"/api/v1/reports/{rid}").json()
    assert rep["status"] == "ready" and rep["pages"] > 3 and len(rep["sha256"]) == 64
    dl = analyst.get(f"/api/v1/reports/{rid}/download")
    assert dl.status_code == 200 and dl.content[:5] == b"%PDF-" and hashlib.sha256(dl.content).hexdigest() == rep["sha256"]
    assert audit_rows("action = 'report.downloaded' AND target_id = :t", t=rid)
    # integrity verification: the original verifies, a modified copy does not
    ok = analyst.post("/api/v1/reports/verify", files={"file": ("r.pdf", dl.content, "application/pdf")}).json()
    assert ok["valid"] is True and ok["report"] == rep["ref"]
    bad = analyst.post("/api/v1/reports/verify", files={"file": ("r.pdf", dl.content + b"%tampered", "application/pdf")}).json()
    assert bad["valid"] is False
    # tenant isolation: another organization can neither see nor download it
    other = login(make_user(tenant_b, "company_admin"))
    assert other.get(f"/api/v1/reports/{rid}").status_code == 404
    assert other.get(f"/api/v1/reports/{rid}/download").status_code == 404
    assert all(x["id"] != rid for x in other.get("/api/v1/reports").json()["items"])
    assert other.post("/api/v1/reports/verify", files={"file": ("r.pdf", dl.content, "application/pdf")}).json()["valid"] is False
    # invalid input
    assert analyst.post("/api/v1/reports", json={"category": "nope"}).status_code == 422
    assert analyst.post("/api/v1/reports", json={"category": "executive", "start": "2026-01-10T00:00:00Z", "end": "2026-01-01T00:00:00Z"}).status_code == 422


def test_templates_schedules_delivery_and_branding(tenant_a):
    from app.reports.service import run_due_schedules

    admin = login(make_user(tenant_a, "company_admin"))
    analyst = login(make_user(tenant_a, "security_analyst"))
    t = analyst.post("/api/v1/report-templates", json={"name": "Board pack", "category": "executive", "sections": ["executive_summary", "rating"]})
    assert t.status_code == 201
    assert analyst.post("/api/v1/report-schedules", json={"name": "x", "category": "executive"}).status_code == 403
    s = admin.post("/api/v1/report-schedules", json={"name": "Monthly exec", "category": "executive", "template_id": t.json()["id"], "period_days": 30,
                                                    "frequency": "monthly", "recipients": ["ciso@example.com"]})
    assert s.status_code == 201 and s.json()["next_run_at"] > datetime.now(timezone.utc).isoformat()
    with owner_engine.connect() as c:
        c.execute(text("UPDATE report_schedules SET next_run_at = now() - interval '1 minute' WHERE id = :i"), {"i": s.json()["id"]})
    assert run_due_schedules() == 1
    assert run_reports() == ["ready"]
    rep = admin.get("/api/v1/reports").json()["items"][0]
    assert rep["scheduled"] and rep["delivery"]["status"].startswith("SMTP is not configured")
    assert audit_rows("action = 'report.delivered'")
    # branding: logos are re-encoded; non-images are refused; analysts cannot change branding
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (40, 20), (200, 30, 30)).save(buf, "JPEG")
    assert admin.post("/api/v1/report-branding/logo", files={"file": ("l.jpg", buf.getvalue(), "image/jpeg")}).status_code == 200
    logo = admin.get("/api/v1/report-branding/logo")
    assert logo.status_code == 200 and logo.content[:8] == b"\x89PNG\r\n\x1a\n"
    assert admin.post("/api/v1/report-branding/logo", files={"file": ("x.png", b"<svg onload=alert(1)>", "image/png")}).status_code == 422
    assert admin.put("/api/v1/report-branding", json={"display_name": "Acme", "accent_color": "#123456"}).json()["display_name"] == "Acme"
    assert analyst.put("/api/v1/report-branding", json={"display_name": "x"}).status_code == 403
    assert admin.put("/api/v1/report-branding", json={"accent_color": "red"}).status_code == 422


def test_api_keys_scopes_isolation_and_revocation(tenant_a, tenant_b):
    f_a = make_finding(tenant_a)
    make_finding(tenant_b)
    from conftest import acting_superadmin

    admin, _ = acting_superadmin(tenant_a)
    assert login(make_user(tenant_a, "security_analyst")).post("/api/v1/integrations/api-keys", json={"name": "x", "scopes": ["read"]}).status_code == 403
    assert login(make_user(tenant_a, "company_admin")).post("/api/v1/integrations/api-keys", json={"name": "x", "scopes": ["read"]}).status_code == 403
    r = admin.post("/api/v1/integrations/api-keys", json={"name": "SIEM", "scopes": ["read"], "expires_in_days": 30})
    assert r.status_code == 201
    key = r.json()["key"]
    assert key.startswith("emp_") and key not in json.dumps(admin.get("/api/v1/integrations/api-keys").json())
    from fastapi.testclient import TestClient
    from app.main import app

    c = TestClient(app, base_url="https://testserver")          # no cookies, no CSRF token
    h = {"Authorization": f"Bearer {key}"}
    items = c.get("/api/v1/findings?status=active", headers=h).json()["items"]
    assert items and {i["tenant_id"] for i in items} == {str(tenant_a)}
    assert c.post(f"/api/v1/findings/{f_a}/revalidate", headers=h).status_code == 403     # scope missing
    assert c.get("/api/v1/me", headers=h).status_code == 403
    assert c.get("/api/v1/users", headers=h).status_code == 403
    assert c.get("/api/v1/integrations/api-keys", headers=h).status_code == 403
    assert c.get("/api/v1/findings", headers={"Authorization": "Bearer emp_deadbeef_wrong"}).status_code == 401
    with owner_engine.connect() as conn:
        row = conn.execute(text("SELECT key_hash, last_used_at FROM api_keys WHERE tenant_id = :t"), {"t": tenant_a}).one()
        assert key not in row.key_hash and row.last_used_at is not None
        assert conn.execute(text("SELECT count(*) FROM audit_events WHERE metadata::text LIKE :k OR after_state::text LIKE :k"),
                            {"k": f"%{key}%"}).scalar() == 0
    admin.post(f"/api/v1/integrations/api-keys/{r.json()['id']}/revoke")
    assert c.get("/api/v1/findings", headers=h).status_code == 401


class _Hook(BaseHTTPRequestHandler):
    received: list = []

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers["Content-Length"]))
        _Hook.received.append((dict(self.headers), body))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def hook_server():
    srv = HTTPServer(("127.0.0.1", 0), _Hook)
    _Hook.received = []
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/hook"
    srv.shutdown()


def test_webhooks_signed_delivery_events_and_validation(tenant_a, hook_server):
    from app.db import scoped_tx
    from app.integrations import webhooks
    from app.scanning.checks import Observation
    from app.scanning.findings_engine import apply_observations

    from conftest import acting_superadmin

    admin, _ = acting_superadmin(tenant_a)
    for bad in ("ftp://example.com/x", "https://user:pw@example.com/x", "https://does-not-exist.invalid/x"):
        assert admin.post("/api/v1/integrations/webhooks", json={"name": "x", "url": bad, "events": ["finding.created"]}).status_code == 422
    assert admin.post("/api/v1/integrations/webhooks", json={"name": "x", "url": hook_server, "events": ["nope"]}).status_code == 422
    r = admin.post("/api/v1/integrations/webhooks", json={"name": "SIEM", "url": hook_server, "events": ["finding.created"]})
    assert r.status_code == 201
    secret, hid = r.json()["secret"], r.json()["id"]
    assert secret not in json.dumps(admin.get("/api/v1/integrations/webhooks").json())
    # a new critical finding emits an event that becomes a signed delivery
    ob = Observation("net.exposed_database", "service", "198.51.100.9:5432", "198.51.100.9:5432/tcp", "fail", {"port": 5432}, "network")
    with scoped_tx("tenant", tenant_a) as db:
        apply_observations(db, tenant_a, None, [ob], {})
    webhooks.fan_out()
    assert webhooks.deliver_due() >= 1
    hdrs, body = _Hook.received[-1]
    assert hdrs["X-Emprit-Event"] == "finding.created"
    t, v1 = dict(p.split("=", 1) for p in hdrs["X-Emprit-Signature"].split(","))["t"], dict(p.split("=", 1) for p in hdrs["X-Emprit-Signature"].split(","))["v1"]
    assert hmac.compare_digest(v1, hmac.new(secret.encode(), f"{t}.".encode() + body, hashlib.sha256).hexdigest())
    payload = json.loads(body)
    assert payload["event"] == "finding.created" and payload["data"]["severity"] in ("critical", "high")
    d = admin.get(f"/api/v1/integrations/webhooks/{hid}/deliveries").json()["items"]
    assert d[0]["status"] == "delivered"
    assert admin.post(f"/api/v1/integrations/webhooks/{hid}/test").json()["ok"] is True
    ov = admin.get("/api/v1/integrations").json()
    assert ov["health"]["webhooks"]["enabled"] == 1 and ov["health"]["smtp"] == "not configured"


def test_audit_retention_guards_and_pdf_export(tenant_a, superadmin):
    from app.db import scoped_tx

    with owner_engine.connect() as c:
        with pytest.raises(Exception):
            c.execute(text("SELECT * FROM audit_prune(30)"))
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT pruned FROM audit_prune(3650)")).scalar() == 0
        assert c.execute(text("SELECT first_invalid_id FROM audit_verify_chain()")).scalar() is None
    # the application role cannot delete audit events even with the pruning flag set
    with pytest.raises(Exception):
        with scoped_tx("system") as db:
            db.execute(text("SELECT set_config('emprit.audit_prune', 'on', true)"))
            db.execute(text("DELETE FROM audit_events"))
    sa = login(superadmin)
    assert sa.put("/api/v1/platform/settings", json={"audit_retention_days": 30}).status_code == 422
    assert sa.put("/api/v1/platform/settings", json={"audit_retention_days": 365}).json()["audit_retention_days"] == 365
    pdf = sa.get("/api/v1/audit-events/export-pdf")
    assert pdf.status_code == 200 and pdf.content[:5] == b"%PDF-"
    assert audit_rows("action = 'audit.exported' AND metadata->>'format' = 'pdf'")
    admin = login(make_user(tenant_a, "company_admin"))
    assert admin.get("/api/v1/audit-events/export-pdf").status_code == 200       # own organization only
    assert admin.get("/api/v1/platform/updates").status_code == 403
    assert admin.put("/api/v1/platform/settings", json={"audit_retention_days": 365}).status_code == 403


def test_engine_manager_resolution_and_job_rules(tmp_path, monkeypatch, superadmin):
    from app.scanning import engine_manager as em

    monkeypatch.setattr(em, "ROOT", tmp_path)
    monkeypatch.setattr(em, "ACTIVE", tmp_path / "active.json")
    monkeypatch.setattr(em, "_cache", (0.0, {}))
    assert em.resolve("ls") is not None                     # falls back to the image binary
    outside = tmp_path.parent / "evil"
    outside.write_text("#!/bin/sh\n")
    outside.chmod(0o755)
    em._write_active({"ls": {"version": "9.9.9", "path": str(outside)}})
    assert em.resolve("ls") != str(outside)                 # pointer outside the engines volume is ignored
    inside = tmp_path / "nuclei" / "9.9.9" / "nuclei"
    inside.parent.mkdir(parents=True)
    inside.write_text("#!/bin/sh\necho 'Nuclei Engine Version: v9.9.9'\n")
    inside.chmod(0o755)
    em.activate("nuclei", "9.9.9")
    assert em.resolve("nuclei") == str(inside) and em.version_of(str(inside)) == "9.9.9"
    with pytest.raises(ValueError):
        em.install("nuclei", "latest; rm -rf /")
    with pytest.raises(RuntimeError):
        em.activate("nuclei", "1.0.0")                      # not installed
    em.activate("nuclei", None)                             # rollback to built-in
    assert "nuclei" not in json.loads((tmp_path / "active.json").read_text())
    sa = login(superadmin)
    assert sa.post("/api/v1/platform/engines/unknown/jobs", json={"action": "install", "version": "1.0.0"}).status_code == 404
    r = sa.post("/api/v1/platform/engines/nuclei/jobs", json={"action": "install", "version": "3.11.2"})
    assert r.status_code == 202
    assert sa.post("/api/v1/platform/engines/nuclei/jobs", json={"action": "rollback"}).status_code == 409   # one pending job per engine
    with owner_engine.connect() as c:
        c.execute(text("UPDATE engine_jobs SET status = 'failed' WHERE status = 'queued'"))
    assert sa.put("/api/v1/platform/engines/policy", json={"policy": {"nuclei": "sometimes"}}).status_code == 422
    assert sa.put("/api/v1/platform/intel/intervals", json={"intervals": {"news": 0.01}}).status_code == 422
    from app import ratelimit

    ratelimit.client().set("emprit:scanner:heartbeat", "2026-12-01T00:00:00Z", ex=60)   # real workers publish heartbeats
    u = sa.get("/api/v1/platform/updates").json()
    assert next(c for c in u["platform"]["components"] if c["name"] == "Scanner worker")["heartbeat"] == "2026-12-01T00:00:00Z"
    assert {e["name"] for e in u["engines"]} == set(em.REPOS) and len(u["intel"]) == 8


def test_superadmin_organization_context_full_access(tenant_a, tenant_b, superadmin):
    """X-Emprit-Tenant: a superadmin works inside one organization with tenant-scoped (RLS) access."""
    from test_asm import verified_target

    f_a = make_finding(tenant_a, severity="high")
    make_finding(tenant_b, severity="high")
    sa = login(superadmin)
    h = {"X-Emprit-Tenant": str(tenant_a)}
    assert sa.post("/api/v1/platform/context", json={"tenant_id": str(tenant_a)}).status_code == 200
    assert audit_rows("action = 'platform.tenant_context_entered' AND tenant_id = :t", t=str(tenant_a))
    items = sa.get("/api/v1/findings?status=active", headers=h).json()["items"]
    assert items and {i["tenant_id"] for i in items} == {str(tenant_a)}          # only this organization (RLS)
    ov = sa.get("/api/v1/overview", headers=h).json()
    assert ov["scope"] == "tenant" and ov["tenant"]["id"] == str(tenant_a)
    # change tenant configuration, triage / revalidate, plan, scope, users — all without naming the tenant
    assert sa.patch("/api/v1/organization", headers=h, json={"industry": "Banking"}).json()["industry"] == "Banking"
    assert sa.put("/api/v1/remediation-settings", headers=h, json={"sla_critical_days": 5, "sla_high_days": 20, "sla_medium_days": 60,
                                                                   "sla_low_days": 120, "kev_days": 7, "regression_check_days": 7}).status_code == 200
    assert sa.post(f"/api/v1/findings/{f_a}/status", headers=h, json={"status": "in_progress"}).status_code == 200
    assert sa.post(f"/api/v1/findings/{f_a}/revalidate", headers=h).status_code == 202
    assert sa.get("/api/v1/improvement-plan", headers=h).status_code == 200
    assert sa.post("/api/v1/scope/targets", headers=h, json={"kind": "domain", "value": "ctx-example.co.id"}).status_code == 201
    u = sa.post("/api/v1/users", headers=h, json={"email": f"ctx-{uuid.uuid4().hex[:6]}@example.com", "full_name": "Ctx User", "role": "security_analyst"})
    assert u.status_code == 201 and u.json()["user"]["tenant_id"] == str(tenant_a)
    assert sa.post("/api/v1/users", headers=h, json={"email": "x-sa@example.com", "full_name": "x", "role": "superadmin"}).status_code == 422
    with owner_engine.connect() as c:
        c.execute(text("UPDATE validations SET status = 'cancelled' WHERE status = 'queued'"))
    # writes are recorded against the organization with the cross-tenant marker
    assert audit_rows("action = 'tenant.profile_updated' AND tenant_id = :t AND metadata->>'cross_tenant' = 'true'", t=str(tenant_a))
    # platform endpoints stay platform-wide; a bad context is refused
    assert len(sa.get("/api/v1/tenants", headers=h).json()["items"]) >= 2
    assert sa.get("/api/v1/findings", headers={"X-Emprit-Tenant": "not-a-uuid"}).status_code == 400
    assert sa.get("/api/v1/findings", headers={"X-Emprit-Tenant": str(uuid.uuid4())}).status_code == 404
    # the header means nothing for tenant users
    admin_b = login(make_user(tenant_b, "company_admin"))
    got = admin_b.get("/api/v1/findings?status=active", headers=h).json()["items"]
    assert {i["tenant_id"] for i in got} == {str(tenant_b)}


def test_report_renderer_never_fetches_files_or_network():
    """Report HTML is built from organization data; resources other than embedded data: URIs are refused."""
    from weasyprint import HTML

    from app.reports.render import _deny_fetch

    pdf = HTML(string='<img src="file:///etc/passwd"><img src="http://169.254.169.254/latest/meta-data"><link rel=stylesheet href="https://example.com/x.css">'
                      '<img src="data:image/gif;base64,R0lGODlhAQABAAAAACw=">', url_fetcher=_deny_fetch()).write_pdf()
    assert pdf[:5] == b"%PDF-" and b"root:x:0:0" not in pdf
