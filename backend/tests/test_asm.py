"""Phase 2: scope enforcement, scanning pipeline, findings lifecycle and tenant isolation."""
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, text

from conftest import audit_rows, login, make_user, owner_engine, reauth

app_engine = create_engine(os.environ["EMPRIT_DATABASE_URL"])


# ------------------------------------------------------------------ helpers
def verified_target(tenant_id, value="target.emprit.test", kind="domain") -> uuid.UUID:
    tid = uuid.uuid4()
    with owner_engine.connect() as c:
        c.execute(text("INSERT INTO scope_targets (id, tenant_id, kind, value, include_subdomains, status, "
                       "verification_method, verification_token, verified_at) "
                       "VALUES (:id, :t, :k, :v, true, 'verified', 'attestation', 'x', now())"),
                  {"id": tid, "t": tenant_id, "k": kind, "v": value})
    return tid


class FakeDns:
    """Deterministic DNS for email/DNS checks (the pipeline still resolves hosts for real)."""

    def __init__(self, records=None):
        self.records = records or {}

    def query(self, name, rtype):
        return self.records.get((name, rtype), None if name.startswith("_dmarc") else [])


def unavailable(*_a, **_k):
    from app.scanning.tools import EngineUnavailable

    raise EngineUnavailable("engine not installed in test image")


# ------------------------------------------------------------------ scope normalisation
def test_scope_normalisation_and_private_refusal(monkeypatch):
    from app.scanning import scope

    assert scope.normalise_target("domain", "WWW.Example.COM.") == "www.example.com"
    assert scope.normalise_target("cidr", "8.8.8.0/24") == "8.8.8.0/24"
    with pytest.raises(scope.ScopeError):
        scope.normalise_target("domain", "https://example.com")
    with pytest.raises(scope.ScopeError):
        scope.normalise_target("cidr", "8.8.0.0/16")  # too large
    monkeypatch.setattr(scope, "private_allowed", lambda: False)
    for bad in ("10.0.0.1", "127.0.0.1", "169.254.169.254", "192.168.1.1", "::1"):
        with pytest.raises(scope.ScopeError):
            scope.normalise_target("ip", bad)


def test_scope_matching_and_exclusions():
    from app.scanning.scope import Scope, TargetSpec

    s = Scope([TargetSpec("1", "domain", "example.com", True), TargetSpec("2", "domain", "only.example.org", False)],
              ["*.dev.example.com", "admin.example.com"])
    assert s.allows_host("example.com") and s.allows_host("www.example.com")
    assert not s.allows_host("evil-example.com") and not s.allows_host("example.com.evil.net")
    assert not s.allows_host("x.dev.example.com") and not s.allows_host("admin.example.com")
    assert s.allows_host("only.example.org") and not s.allows_host("sub.only.example.org")


# ------------------------------------------------------------------ API: scope & scans
def test_scope_workflow_and_scan_authorisation(tenant_a, superadmin, monkeypatch):
    from app.scanning import scope as scope_mod

    monkeypatch.setattr(scope_mod, "private_allowed", lambda: False)  # production policy
    admin = make_user(tenant_a, "company_admin")
    analyst = make_user(tenant_a, "security_analyst")
    ca = login(admin)
    r = ca.post("/api/v1/scope/targets", json={"kind": "domain", "value": "Shop.Example.com"})
    assert r.status_code == 201, r.text
    target = r.json()
    assert target["value"] == "shop.example.com" and target["status"] == "pending_verification"
    assert target["verification"]["dns_txt"]["name"] == "_emprit-verification.shop.example.com"
    assert ca.post("/api/v1/scope/targets", json={"kind": "ip", "value": "10.1.2.3"}).status_code == 422

    an = login(analyst)
    assert an.post("/api/v1/scope/targets", json={"kind": "domain", "value": "x.example.com"}).status_code == 403
    # unverified targets can never be scanned
    r = an.post("/api/v1/scans", json={"profile": "quick", "target_ids": [target["id"]]})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "unverified_target"
    # planned profiles are refused
    assert an.post("/api/v1/scans", json={"profile": "vulnerability", "target_ids": [target["id"]]}).status_code == 422
    # company admins cannot self-attest; superadmins can, with a justification
    assert ca.post(f"/api/v1/scope/targets/{target['id']}/attest", json={"note": "x" * 30}).status_code == 403
    sa = login(superadmin)
    r = sa.post(f"/api/v1/scope/targets/{target['id']}/attest", json={"note": "Authorised under engagement letter LOA-2026-117"})
    assert r.status_code == 200 and r.json()["status"] == "verified"
    r = an.post("/api/v1/scans", json={"profile": "quick", "target_ids": [target["id"]]})
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] == "queued"
    r = an.post(f"/api/v1/scans/{scan['id']}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    assert audit_rows("action = 'scope.target_attested'") and audit_rows("action = 'scan.stopped'")


def test_scan_cannot_reference_other_tenants_targets(tenant_a, tenant_b):
    foreign = verified_target(tenant_b, "foreign.example.net")
    c = login(make_user(tenant_a, "security_analyst"))
    r = c.post("/api/v1/scans", json={"profile": "quick", "target_ids": [str(foreign)]})
    assert r.status_code == 404
    r = c.post("/api/v1/scans", json={"profile": "quick", "target_ids": [str(foreign)], "tenant_id": str(tenant_b)})
    assert r.status_code == 403


def test_asm_data_is_tenant_isolated(tenant_a, tenant_b):
    verified_target(tenant_b, "bravo.example.net")
    with owner_engine.connect() as c:
        aid = c.execute(text("INSERT INTO assets (tenant_id, kind, value, attribution, confidence) "
                             "VALUES (:t, 'domain', 'bravo.example.net', 'confirmed', 100) RETURNING id"), {"t": tenant_b}).scalar()
        fid = c.execute(text("INSERT INTO findings (tenant_id, dedupe_key, rule_id, asset_id, location, title, category, severity, "
                             "confidence, risk_score, source_engine) VALUES (:t, repeat('a',64), 'dns.spf_missing', :a, "
                             "'bravo.example.net', 'x', 'email', 'medium', 'confirmed', 50, 'test') RETURNING id"),
                        {"t": tenant_b, "a": aid}).scalar()
    c = login(make_user(tenant_a, "company_admin"))
    assert c.get("/api/v1/scope").json()["targets"] == []
    assert c.get("/api/v1/assets").json()["items"] == []
    assert c.get("/api/v1/findings").json()["items"] == []
    assert c.get(f"/api/v1/assets/{aid}").status_code == 404
    assert c.get(f"/api/v1/findings/{fid}").status_code == 404
    assert c.post(f"/api/v1/findings/{fid}/notes", json={"note": "pwn"}).status_code == 404
    # RLS at the database layer
    with app_engine.connect() as conn, conn.begin():
        conn.execute(text("SELECT set_config('app.scope','tenant',true), set_config('app.tenant_id',:t,true)"), {"t": str(tenant_a)})
        for table in ("scope_targets", "assets", "findings", "scans", "evidence", "finding_events"):
            assert conn.execute(text(f"SELECT count(*) FROM {table} WHERE tenant_id = :b"), {"b": tenant_b}).scalar() == 0


# ------------------------------------------------------------------ findings lifecycle
def test_findings_lifecycle_resolve_requires_evidence_and_regression_reopens(tenant_a):
    from app.db import scoped_tx
    from app.scanning.checks import Observation
    from app.scanning.findings_engine import apply_observations

    fail = Observation("http.hsts_missing", "web", "https://a.example.com", "https://a.example.com", "fail", {"headers": {"hsts": None}})
    ok = Observation("http.hsts_missing", "web", "https://a.example.com", "https://a.example.com", "pass", {"headers": {"hsts": "max-age=31536000"}})
    with scoped_tx("tenant", tenant_a) as db:
        assert apply_observations(db, tenant_a, None, [fail, fail], {})["new"] == 1  # de-duplicated
    with scoped_tx("tenant", tenant_a) as db:
        assert apply_observations(db, tenant_a, None, [ok], {})["resolved"] == 1
    with scoped_tx("tenant", tenant_a) as db:
        assert apply_observations(db, tenant_a, None, [fail], {})["reopened"] == 1
    with owner_engine.connect() as c:
        status = c.execute(text("SELECT status FROM findings WHERE tenant_id=:t AND rule_id='http.hsts_missing'"), {"t": tenant_a}).scalar()
        kinds = [r[0] for r in c.execute(text("SELECT e.kind FROM finding_events e JOIN findings f ON f.id=e.finding_id "
                                              "WHERE f.tenant_id=:t ORDER BY e.id"), {"t": tenant_a})]
        outcomes = [r[0] for r in c.execute(text("SELECT outcome FROM evidence WHERE tenant_id=:t ORDER BY captured_at"), {"t": tenant_a})]
    assert status == "reopened"
    assert kinds == ["detected", "verified_fixed", "regressed"]
    assert outcomes == ["fail", "pass", "fail"]


def test_accepted_risk_is_not_overridden_by_scans(tenant_a):
    from app.db import scoped_tx
    from app.scanning.checks import Observation
    from app.scanning.findings_engine import apply_observations

    admin = make_user(tenant_a, "company_admin")
    analyst = make_user(tenant_a, "security_analyst")
    fail = Observation("dns.caa_missing", "domain", "acc.example.com", "acc.example.com", "fail", {})
    with scoped_tx("tenant", tenant_a) as db:
        apply_observations(db, tenant_a, None, [fail], {})
    with owner_engine.connect() as c:
        fid = c.execute(text("SELECT id FROM findings WHERE tenant_id=:t AND rule_id='dns.caa_missing'"), {"t": tenant_a}).scalar()
    an = login(analyst)
    assert an.post(f"/api/v1/findings/{fid}/status", json={"status": "in_progress"}).status_code == 200
    assert an.post(f"/api/v1/findings/{fid}/status", json={"status": "accepted_risk", "reason": "business decision",
                                                           "accepted_until": "2099-01-01T00:00:00Z"}).status_code == 403
    ad = login(admin)
    assert ad.post(f"/api/v1/findings/{fid}/status", json={"status": "accepted_risk", "reason": "short"}).status_code == 422
    r = ad.post(f"/api/v1/findings/{fid}/status", json={"status": "accepted_risk", "reason": "CA restriction handled by registrar lock",
                                                        "accepted_until": (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()})
    assert r.status_code == 200 and r.json()["status"] == "accepted_risk"
    ok = Observation("dns.caa_missing", "domain", "acc.example.com", "acc.example.com", "pass", {})
    with scoped_tx("tenant", tenant_a) as db:
        assert apply_observations(db, tenant_a, None, [ok], {})["resolved"] == 0
    assert ad.get(f"/api/v1/findings/{fid}").json()["status"] == "accepted_risk"


# ------------------------------------------------------------------ pipeline integration
def test_full_scan_pipeline_against_local_target(tenant_a):
    from app.scanning.pipeline import ScanRun, Toolkit

    target = verified_target(tenant_a)
    with owner_engine.connect() as c:
        scan_id = c.execute(text("INSERT INTO scans (tenant_id, profile, target_ids, status, started_at) "
                                 "VALUES (:t, 'full', ARRAY[:g]::uuid[], 'running', now()) RETURNING id"),
                            {"t": tenant_a, "g": str(target)}).scalar()
    kit = Toolkit(dns=FakeDns(), subfinder=unavailable, dnsx=unavailable, httpx_probe=unavailable, naabu=unavailable,
                  rdap_domain=lambda d: None, rdap_ip=lambda ip: None, ct_lookup=lambda d: None,
                  ensure_intel=lambda products: (0, []))
    ScanRun(scan_id, kit).execute()

    with owner_engine.connect() as c:
        scan = c.execute(text("SELECT status, error, stats FROM scans WHERE id=:s"), {"s": scan_id}).one()
        assert scan.status == "completed", scan.error
        rules = {r[0] for r in c.execute(text("SELECT rule_id FROM findings WHERE tenant_id=:t"), {"t": tenant_a})}
        kinds = {r[0] for r in c.execute(text("SELECT kind FROM assets WHERE tenant_id=:t"), {"t": tenant_a})}
        services = {r[0] for r in c.execute(text("SELECT value FROM assets WHERE tenant_id=:t AND kind='service'"), {"t": tenant_a})}
        evidence_dump = c.execute(text("SELECT string_agg(data::text, ' ') FROM evidence WHERE tenant_id=:t"), {"t": tenant_a}).scalar()
        phases = [r[0] for r in c.execute(text("SELECT DISTINCT phase FROM scan_events WHERE scan_id=:s"), {"s": scan_id})]

    expected = {"http.hsts_missing", "http.csp_missing", "http.xcto_missing", "http.clickjacking", "http.server_disclosure",
                "http.cookie_no_secure", "http.no_https_redirect", "tls.cert_hostname_mismatch", "tls.cert_untrusted",
                "net.exposed_database",
                "dns.spf_missing", "dns.dmarc_missing", "dns.caa_missing"}
    assert expected <= rules, f"missing: {expected - rules}"
    assert {"domain", "ip", "service", "web"} <= kinds
    assert any(s.endswith(":6379/tcp") for s in services)
    assert "testvalue" not in evidence_dump  # cookie values are never stored
    assert {"discovery", "audit", "risk_analysis", "findings", "remediation", "evidence"} <= set(phases)


def test_scheduler_queues_scans_for_verified_targets_only(tenant_a):
    from app.worker import _run_due_schedules

    good = verified_target(tenant_a, "sched.example.com")
    with owner_engine.connect() as c:
        c.execute(text("INSERT INTO scan_schedules (tenant_id, name, profile, target_ids, interval_hours, next_run_at) "
                       "VALUES (:t, 'nightly', 'quick', ARRAY[:g]::uuid[], 24, now() - interval '1 minute')"),
                  {"t": tenant_a, "g": str(good)})
    assert _run_due_schedules() >= 1
    with owner_engine.connect() as c:
        n = c.execute(text("SELECT count(*) FROM scans WHERE tenant_id=:t AND schedule_id IS NOT NULL"), {"t": tenant_a}).scalar()
        nxt = c.execute(text("SELECT next_run_at > now() FROM scan_schedules WHERE tenant_id=:t"), {"t": tenant_a}).scalar()
    assert n == 1 and nxt


def test_superadmin_must_name_tenant_for_scope_writes(superadmin, tenant_a):
    c = login(superadmin)
    r = c.post("/api/v1/scope/targets", json={"kind": "domain", "value": "sa.example.com"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "tenant_required"
    r = c.post("/api/v1/scope/targets", json={"kind": "domain", "value": "sa.example.com", "tenant_id": str(tenant_a)})
    assert r.status_code == 201
    rows = audit_rows("action = 'scope.target_added' AND tenant_id = :t", t=tenant_a)
    assert rows[-1]["metadata"]["cross_tenant"] is True


def test_hostname_matching():
    from app.scanning.checks import hostname_matches

    assert hostname_matches("www.example.com", ["*.example.com"], None)
    assert not hostname_matches("a.b.example.com", ["*.example.com"], None)
    assert not hostname_matches("example.com", ["*.example.com"], None)
    assert hostname_matches("example.com", [], "example.com")
    assert not hostname_matches("example.com", ["other.com"], "example.com")  # CN ignored when SAN present
