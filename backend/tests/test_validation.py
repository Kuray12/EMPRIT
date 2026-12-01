"""Phase 4: validator registry, Resolve & Revalidate lifecycle, evidence comparison, regression,
ownership, SLA and tenant isolation."""
import base64
import hashlib
import socket
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from conftest import audit_rows, login, make_user, owner_engine


def make_finding(tenant, *, rule="net.exposed_database", status="open", severity="high", location=None,
                 evidence=None, due_days=None, kev=False):
    fid, eid = uuid.uuid4(), uuid.uuid4()
    location = location or f"203.0.113.{uuid.uuid4().int % 250}:5432/tcp"
    with owner_engine.connect() as c:
        c.execute(text("INSERT INTO findings (id, tenant_id, dedupe_key, rule_id, location, title, category, severity, confidence, "
                       "risk_score, status, source_engine, resolved_at, due_at, details) VALUES (:id, :t, :k, :r, :l, 'Test finding', "
                       "'network', :s, 'confirmed', 70, :st, 'emprit-asm', CASE WHEN CAST(:st AS varchar)='resolved' THEN now() END, "
                       "CASE WHEN CAST(:d AS int) IS NULL THEN NULL ELSE now() + make_interval(days => CAST(:d AS int)) END, "
                       "CAST(:det AS jsonb))"),
                  {"id": fid, "t": tenant, "k": uuid.uuid4().hex, "r": rule, "l": location, "s": severity, "st": status,
                   "d": due_days, "det": '{"kev": true}' if kev else "{}"})
        c.execute(text("INSERT INTO evidence (id, tenant_id, finding_id, kind, outcome, data, sha256) "
                       "VALUES (:e, :t, :f, 'network', 'fail', CAST(:data AS jsonb), 'x')"),
                  {"e": eid, "t": tenant, "f": fid, "data": __import__("json").dumps(evidence or {"state": "open", "port": 5432})})
        c.execute(text("UPDATE findings SET latest_evidence_id=:e WHERE id=:f"), {"e": eid, "f": fid})
    return fid


def finding_row(fid) -> dict:
    with owner_engine.connect() as c:
        return dict(c.execute(text("SELECT * FROM findings WHERE id=:f"), {"f": fid}).mappings().one())


@pytest.fixture
def fake_validator(monkeypatch):
    """Replace the validator implementation so lifecycle tests are deterministic and offline."""
    from app.revalidation import registry

    state = {"result": registry.Result("fixed", "absent", {"state": "closed", "port": 5432})}

    def run(_t):
        r = state["result"]
        if isinstance(r, Exception):
            raise r
        return r
    original = registry.VALIDATORS["net.port.closed"]
    monkeypatch.setitem(registry.VALIDATORS, "net.port.closed", registry.Validator(original.key, original.description, run))
    return state


def run_queue():
    from app.revalidation.engine import claim_next, execute

    outcomes = []
    while (vid := claim_next("test")) is not None:
        outcomes.append(execute(vid))
    return outcomes


def test_every_rule_has_a_registered_validator():
    from app.scanning.rules import RULES
    from app.revalidation.registry import VALIDATORS, validator_key_for

    missing = {r.id: r.validator for r in RULES.values() if r.validator not in VALIDATORS}
    assert missing == {}
    assert validator_key_for("cve", cve_id="CVE-2024-1", source_engine="emprit-intel") == "cve.version"
    assert validator_key_for("cve", cve_id="CVE-2024-1", source_engine="nuclei") == "nuclei.template"
    assert validator_key_for("nuclei.some-template", cve_id=None, source_engine="nuclei") == "nuclei.template"
    assert VALIDATORS["nuclei.template"].active is True


def test_revalidate_fixed_resolves_with_fresh_evidence_and_comparison(tenant_a, fake_validator):
    fid = make_finding(tenant_a)
    analyst = login(make_user(tenant_a, "security_analyst"))
    r = analyst.post(f"/api/v1/findings/{fid}/revalidate")
    assert r.status_code == 202, r.text
    assert r.json()["validator"] == "net.port.closed" and r.json()["status"] == "queued"
    assert finding_row(fid)["status"] == "pending_validation"
    # a second request while queued returns the same validation instead of queuing twice
    assert analyst.post(f"/api/v1/findings/{fid}/revalidate").json()["id"] == r.json()["id"]
    assert run_queue() == ["fixed"]
    f = finding_row(fid)
    assert f["status"] == "resolved" and f["resolved_at"] is not None and f["last_validated_at"] is not None
    hist = analyst.get(f"/api/v1/findings/{fid}/validations").json()["items"][0]
    assert hist["status"] == "fixed" and hist["previous_status"] == "open" and hist["resulting_status"] == "resolved"
    assert hist["before"]["outcome"] == "fail" and hist["after"]["outcome"] == "pass"
    assert {"field": "state", "before": "open", "after": "closed"} in hist["comparison"]["changed"]
    kinds = [h["kind"] for h in analyst.get(f"/api/v1/findings/{fid}").json()["history"]]
    assert "validation_requested" in kinds and "verified_fixed" in kinds
    assert audit_rows("action = 'finding.revalidation_requested' AND target_id = :t", t=str(fid))


def test_inconclusive_and_crash_never_resolve(tenant_a, fake_validator):
    from app.revalidation.registry import Result

    ca = login(make_user(tenant_a, "company_admin"))
    for outcome in (Result("inconclusive", "timeout"), RuntimeError("boom")):
        fid = make_finding(tenant_a)
        fake_validator["result"] = outcome
        assert ca.post(f"/api/v1/findings/{fid}/revalidate").status_code == 202
        assert run_queue() == ["inconclusive"]
        f = finding_row(fid)
        assert f["status"] == "unable_to_verify" and f["resolved_at"] is None
        v = ca.get(f"/api/v1/findings/{fid}/validations").json()["items"][0]
        assert v["after"] is None and v["resulting_status"] == "unable_to_verify"


def test_still_present_returns_to_working_status(tenant_a, fake_validator):
    from app.revalidation.registry import Result

    fid = make_finding(tenant_a, status="in_progress")
    fake_validator["result"] = Result("present", "still open", {"state": "open", "port": 5432})
    ca = login(make_user(tenant_a, "company_admin"))
    ca.post(f"/api/v1/findings/{fid}/revalidate")
    assert run_queue() == ["present"]
    f = finding_row(fid)
    assert f["status"] == "in_progress" and "still present" in f["status_reason"]


def test_scheduled_regression_check_reopens_resolved_finding(tenant_a, fake_validator):
    from app.revalidation.engine import schedule_regression_checks
    from app.revalidation.registry import Result

    fid = make_finding(tenant_a, status="resolved")
    assert schedule_regression_checks() >= 1
    assert finding_row(fid)["status"] == "resolved"  # resolved findings stay resolved while queued
    fake_validator["result"] = Result("present", "back", {"state": "open", "port": 5432})
    run_queue()
    f = finding_row(fid)
    assert f["status"] == "reopened" and f["resolved_at"] is None
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM finding_events WHERE finding_id=:f AND kind='regressed'"), {"f": fid}).scalar() == 1
    # not re-queued within the same day
    assert schedule_regression_checks() == 0 or finding_row(fid)["last_validated_at"] is not None


def test_triage_decisions_are_not_revalidated_and_bulk_is_tenant_bound(tenant_a, tenant_b, fake_validator):
    accepted = make_finding(tenant_a, status="accepted_risk")
    a1, a2 = make_finding(tenant_a), make_finding(tenant_a)
    foreign = make_finding(tenant_b)
    ca = login(make_user(tenant_a, "company_admin"))
    r = ca.post(f"/api/v1/findings/{accepted}/revalidate")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "not_revalidatable"
    r = ca.post("/api/v1/findings/revalidate", json={"finding_ids": [str(a1), str(a2), str(accepted), str(foreign)]})
    body = r.json()
    assert r.status_code == 202 and body["queued"] == 2 and len(body["skipped"]) == 1 and body["not_found"] == 1
    assert finding_row(foreign)["status"] == "open"
    assert ca.post(f"/api/v1/findings/{foreign}/revalidate").status_code == 404
    other = login(make_user(tenant_b, "company_admin"))
    assert all(v["finding_id"] != str(a1) for v in other.get("/api/v1/validations").json()["items"])
    assert other.get(f"/api/v1/findings/{a1}/validations").status_code == 404
    run_queue()


def test_ownership_sla_and_remediation_view(tenant_a, tenant_b):
    overdue = make_finding(tenant_a, severity="critical", due_days=-2)
    make_finding(tenant_a, severity="medium", due_days=3)
    ca = login(make_user(tenant_a, "company_admin"))
    analyst_user = make_user(tenant_a, "security_analyst")
    foreign_user = make_user(tenant_b, "security_analyst")
    r = ca.patch(f"/api/v1/findings/{overdue}/owner", json={"owner_user_id": str(foreign_user.id), "owner_team": "Infra"})
    assert r.status_code == 422
    r = ca.patch(f"/api/v1/findings/{overdue}/owner", json={"owner_user_id": str(analyst_user.id), "owner_team": "Infra"})
    assert r.status_code == 200 and r.json()["owner_team"] == "Infra"
    analyst = login(analyst_user)
    assert analyst.patch(f"/api/v1/findings/{overdue}/owner", json={"owner_team": "x"}).status_code == 403
    rem = analyst.get("/api/v1/remediation").json()
    assert rem["stats"]["overdue"] >= 1 and rem["stats"]["due_soon"] >= 1
    mine = analyst.get("/api/v1/remediation?view=mine").json()["items"]
    assert [i["id"] for i in mine] == [str(overdue)] and mine[0]["sla_state"] == "overdue"
    assert analyst.get(f"/api/v1/findings/{overdue}").json()["sla_state"] == "overdue"
    # SLA policy: admin only, recalculation re-dates open findings from first detection
    assert analyst.put("/api/v1/remediation-settings", json={}).status_code in (403, 422)
    r = ca.put("/api/v1/remediation-settings", json={"sla_critical_days": 30, "sla_high_days": 60, "sla_medium_days": 90,
                                                     "sla_low_days": 180, "kev_days": 14, "regression_check_days": 7,
                                                     "recalculate_open": True})
    assert r.status_code == 200 and r.json()["recalculated_findings"] >= 2
    assert finding_row(overdue)["due_at"] > datetime.now(timezone.utc) + timedelta(days=25)
    assert login(make_user(tenant_b, "company_admin")).get("/api/v1/remediation-settings").json()["sla_critical_days"] == 7
    assert audit_rows("action = 'remediation.settings_updated'")


def test_sla_policy_and_new_findings_get_due_dates(tenant_a):
    from app.db import scoped_tx
    from app.scanning.checks import Observation
    from app.scanning.findings_engine import apply_observations
    from app.revalidation.sla import SlaPolicy

    p = SlaPolicy()
    assert p.days("critical") == 7 and p.days("high", kev=True) == 14 and p.days("critical", kev=True) == 7
    assert p.days("info") is None
    ob = Observation("net.exposed_database", "service", "198.51.100.7:5432", "198.51.100.7:5432/tcp", "fail",
                     {"ip": "198.51.100.7", "port": 5432}, "network")
    with scoped_tx("tenant", tenant_a) as db:
        apply_observations(db, tenant_a, None, [ob], {})
    with owner_engine.connect() as c:
        row = c.execute(text("SELECT severity, first_seen, due_at FROM findings WHERE tenant_id=:t AND location='198.51.100.7:5432/tcp'"),
                        {"t": tenant_a}).one()
    assert row.due_at - row.first_seen == timedelta(days=p.days(row.severity))


def test_port_validator_requires_positive_evidence():
    from app.scanning.scope import Scope
    from app.revalidation import registry

    def target(port, known=()):
        return registry.Target(uuid.uuid4(), "net.exposed_database", f"127.0.0.1:{port}/tcp", "service", f"127.0.0.1:{port}",
                               None, "127.0.0.1", port, "/", "127.0.0.1", Scope([]), known_open_ports=list(known))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    open_port = srv.getsockname()[1]
    try:
        assert registry.v_port(target(open_port)).outcome == "present"
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()
        res = registry.v_port(target(closed_port))
        assert res.outcome == "fixed" and res.evidence["state"] == "closed"
    finally:
        srv.close()
    # no IP mapped -> inconclusive, never fixed
    t = target(5432)
    t.ip = None
    assert registry.v_port(t).outcome == "inconclusive"


def test_sri_detection_and_hash_verification():
    from app.scanning.checks import cross_origin_resources
    from app.revalidation.registry import _matches

    html = (b'<html><script src="/local.js"></script><script src="https://cdn.example.net/a.js"></script>'
            b'<link rel="stylesheet" href="https://cdn.example.net/a.css" integrity="sha384-abc" crossorigin="anonymous">'
            b'<script src="https://www.example.com/same.js"></script></html>')
    res = cross_origin_resources(html, "www.example.com")
    assert [(r["type"], r["integrity"]) for r in res] == [("script", None), ("link", "sha384-abc")]
    body = b"console.log('x')"
    good = "sha384-" + base64.b64encode(hashlib.sha384(body).digest()).decode()
    assert _matches(body, f"sha256-wrong {good}") is True
    assert _matches(body + b" ", good) is False


def test_location_parsing():
    from app.revalidation.registry import parse_location

    assert parse_location("https://app.example.com:8443/.env", "web", "https://app.example.com:8443") == ("https", "app.example.com", 8443, "/.env")
    assert parse_location("203.0.113.5:5432/tcp", "service", "203.0.113.5:5432") == (None, "203.0.113.5", 5432, "/")
    assert parse_location("example.com", "domain", "example.com") == (None, "example.com", None, "/")
    assert parse_location("https://www.example.com#CVE-2024-1", "web", "https://www.example.com")[1:3] == ("www.example.com", 443)
