"""Phase 6: security rating engine, explanations, history, configurable weights, improvement plan."""
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from conftest import audit_rows, login, make_user, owner_engine
from test_asm import verified_target


def F(id_="f1", sev="high", conf="confirmed", status="open", cat="web", rule="http.missing_hsts", vstat=None, cve=None, kev=False, kev_rw=False,
      owner=False, due=None):
    from app.posture.rating import F as Fx

    return Fx(id_, f"title {id_}", rule, cat, sev, conf, status, vstat, cve, "emprit-asm", kev, kev_rw, due, owner, "https://x", {})


def cov(**kw):
    from app.posture.rating import Coverage

    base = {k: Coverage("assessed", 1.0, "test") for k in ("asm", "vulnerability-intel", "api-security", "dns-tls", "brand", "ransomware", "hygiene")}
    for k, v in kw.items():
        base[k] = Coverage(*v) if v else Coverage("no_data", 0.0, "none")
    return base


def calc(findings, coverage, weights=None):
    from app.posture.rating import DEFAULT_WEIGHTS, Inputs, calculate

    return calculate(Inputs(findings, coverage, datetime.now(timezone.utc)), weights or DEFAULT_WEIGHTS)


def test_clean_fully_assessed_scores_100_and_partial_coverage_is_capped():
    r = calc([], cov())
    assert r["score"] == 100 and r["grade"] == "A" and r["coverage_pct"] == 100 and r["confidence"] == "high"
    r = calc([], cov(brand=None, ransomware=None, **{"api-security": None}))    # 35 % of weight missing
    assert r["coverage_pct"] == 65 and r["score"] == 82 and r["cap"] == 82          # no perfect score with gaps
    assert r["modules"]["brand"]["score"] is None                                  # N/A, not full points
    r = calc([], cov(asm=None, **{"vulnerability-intel": None, "api-security": None}, brand=None))
    assert r["coverage_pct"] == 25 and r["score"] is None and r["status"] == "insufficient_coverage"


def test_penalties_are_explainable_and_respect_evidence_and_triage():
    from app.posture.rating import penalty

    assert penalty(F(sev="critical", vstat="needs_verification", cat="vulnerability", cve="CVE-1")) < penalty(F(sev="critical", vstat="confirmed_vulnerable", cat="vulnerability", cve="CVE-1"))
    assert penalty(F(sev="high", kev=True)) > penalty(F(sev="high"))
    assert penalty(F(status="accepted_risk")) == round(penalty(F()) * 0.75, 3)    # accepting a risk is not fixing it
    r = calc([F("a", "critical"), F("b", "high"), F("c", "medium", status="false_positive")], cov())
    asm = r["modules"]["asm"]
    assert round(sum(c["points"] for c in asm["contributions"]), 1) == round(100 - asm["score"], 1)
    assert {c["finding_id"] for c in asm["contributions"]} == {"a", "b"}            # false positive excluded
    assert r["score"] < 100 and r["breakdown"]["by_severity"]["critical"] > r["breakdown"]["by_severity"]["high"]


def test_ransomware_readiness_and_hygiene():
    now = datetime.now(timezone.utc)
    r = calc([F("rdp", "high", rule="net.exposed_remote_access", cat="network"),
              F("cve", "critical", cat="vulnerability", cve="CVE-2", vstat="potentially_affected", kev=True, kev_rw=True, due=now - timedelta(days=1))], cov())
    rw = r["modules"]["ransomware"]
    assert rw["score"] < 70 and {c["reason"] for c in rw["contributions"]} == {"remote access exposed (common ransomware entry point)", "CVE used in ransomware campaigns (CISA KEV)"}
    hy = r["modules"]["hygiene"]
    assert hy["score"] < 100 and any("SLA" in f["factor"] for f in hy["factors"]) and any("owner" in f["factor"] for f in hy["factors"])


def _scan(tenant, target, profile="full", days_ago=0):
    with owner_engine.connect() as c:
        c.execute(text("INSERT INTO scans (tenant_id, profile, target_ids, status, finished_at, stats, options) "
                       "VALUES (:t, :p, ARRAY[CAST(:g AS uuid)], 'completed', now() - make_interval(days => :d), '{}', '{}')"),
                  {"t": tenant, "p": profile, "g": str(target), "d": days_ago})


def _finding(tenant, sev="critical", rule="net.exposed_database", cat="network", status="open"):
    fid = uuid.uuid4()
    with owner_engine.connect() as c:
        c.execute(text("INSERT INTO findings (id, tenant_id, dedupe_key, rule_id, location, title, category, severity, confidence, risk_score, status, source_engine) "
                       "VALUES (:i, :t, :k, :r, '203.0.113.5:5432/tcp', :ti, :c, :s, 'confirmed', 80, :st, 'emprit-asm')"),
                  {"i": fid, "t": tenant, "k": uuid.uuid4().hex, "r": rule, "ti": f"Exposed {rule}", "c": cat, "s": sev, "st": status})
    return fid


def _set_status(fid, status):
    with owner_engine.connect() as c:
        c.execute(text("UPDATE findings SET status = :s, resolved_at = CASE WHEN CAST(:s AS varchar) = 'resolved' THEN now() END WHERE id = :i"), {"s": status, "i": fid})


def test_snapshots_explain_changes_and_plan_tracks_validated_progress(tenant_a):
    from app.posture.engine import recalculate

    with owner_engine.connect() as c:
        c.execute(text("UPDATE intel_feeds SET last_success = now() WHERE name IN ('cisa_kev', 'ransomware_live')"))
    tg = verified_target(tenant_a, "posture-a.example")
    _scan(tenant_a, tg)
    s0 = recalculate(tenant_a, "test")
    assert s0.score is not None and s0.reasons[0]["kind"] == "baseline"
    assert s0.modules["brand"]["score"] is None                       # brand monitoring never ran -> N/A
    db_f = _finding(tenant_a)
    s1 = recalculate(tenant_a, "test")
    assert s1.score < s0.score
    new = [r for r in s1.reasons if r["kind"] == "new_issue"]
    assert new and new[0]["finding_id"] == str(db_f) and new[0]["impact"] < 0
    ca = login(make_user(tenant_a, "company_admin"))
    plan = ca.get("/api/v1/improvement-plan").json()
    rec = next(i for i in plan["items"] if i["kind"] == "finding")
    assert rec["horizon"] == "0-7" and rec["est_impact"] > 0 and rec["progress"] == {"total": 1, "resolved": 0, "pct": 0}
    assert rec["details"]["steps"] and rec["details"]["validation"] and rec["owner_team"]
    assert any(i["kind"] == "coverage" and i["module"] == "brand" for i in plan["items"])
    assert "simulations" in plan["summary"]["note"]
    _set_status(db_f, "resolved")                                    # validated fix
    s2 = recalculate(tenant_a, "test")
    assert s2.score == s0.score
    fixed = [r for r in s2.reasons if r["kind"] == "verified_fixed"]
    assert fixed and fixed[0]["impact"] > 0
    rec2 = next(i for i in ca.get("/api/v1/improvement-plan?include_done=true").json()["items"] if i["id"] == rec["id"])
    assert rec2["status"] == "done" and rec2["progress"]["pct"] == 100
    _set_status(db_f, "reopened")
    s3 = recalculate(tenant_a, "test")
    assert any(r["kind"] == "reopened" for r in s3.reasons) and s3.score < s2.score
    assert next(i for i in ca.get("/api/v1/improvement-plan").json()["items"] if i["id"] == rec["id"])["status"] in ("open", "in_progress")
    # history and overview
    hist = ca.get("/api/v1/rating/history?days=7").json()
    assert len(hist["points"]) >= 4
    ov = ca.get("/api/v1/overview").json()
    assert ov["security_rating"]["score"] == s3.score and ov["improvement"]["open"] >= 1
    assert ov["security_rating"]["previous_score"] is not None


def test_rbac_isolation_weights_and_item_revalidation(tenant_a, tenant_b, superadmin):
    from app.posture.engine import recalculate

    tg = verified_target(tenant_a, "posture-rbac.example")
    _scan(tenant_a, tg)
    _finding(tenant_a, sev="high", rule="net.exposed_database")
    recalculate(tenant_a, "test")
    analyst = login(make_user(tenant_a, "security_analyst"))
    item = next(i for i in analyst.get("/api/v1/improvement-plan").json()["items"] if i["kind"] == "finding")
    assert analyst.patch(f"/api/v1/improvement-plan/{item['id']}", json={"owner_team": "Infra"}).status_code == 403
    r = analyst.post(f"/api/v1/improvement-plan/{item['id']}/revalidate")
    assert r.status_code == 202 and r.json()["queued"] == 1
    with owner_engine.connect() as c:   # do not leave queued work for other tests' queue runners
        c.execute(text("UPDATE validations SET status = 'cancelled' WHERE status = 'queued'"))
    ca = login(make_user(tenant_a, "company_admin"))
    assert ca.patch(f"/api/v1/improvement-plan/{item['id']}", json={"owner_team": "Infra"}).json()["owner_team"] == "Infra"
    other = login(make_user(tenant_b, "company_admin"))
    assert all(i["id"] != item["id"] for i in other.get("/api/v1/improvement-plan").json()["items"])
    assert other.patch(f"/api/v1/improvement-plan/{item['id']}", json={"owner_team": "x"}).status_code == 404
    assert ca.put("/api/v1/rating/config", json={"weights": {"asm": 50}}).status_code == 403
    sa = login(superadmin)
    try:
        assert sa.put("/api/v1/rating/config", json={"weights": {"asm": 0, "unknown": 5}}).status_code == 422
        r = sa.put("/api/v1/rating/config", json={"weights": {"asm": 40, "vulnerability-intel": 20, "api-security": 10, "dns-tls": 10,
                                                              "brand": 10, "ransomware": 5, "hygiene": 5}})
        assert r.status_code == 200
        latest = ca.get("/api/v1/rating").json()
        assert latest["weights"]["asm"] == 40 and any(x["kind"] == "weights" for x in latest["reasons"])
        assert audit_rows("action = 'rating.weights_updated'")
    finally:
        sa.put("/api/v1/rating/config", json={"weights": {"asm": 25, "vulnerability-intel": 25, "api-security": 15, "dns-tls": 10,
                                                          "brand": 10, "ransomware": 10, "hygiene": 5}})


def test_findings_module_filter(tenant_a):
    tg = verified_target(tenant_a, "posture-mod.example")
    _finding(tenant_a, sev="medium", rule="dns.spf_missing", cat="email")
    _finding(tenant_a, sev="medium", rule="net.exposed_database", cat="network")
    ca = login(make_user(tenant_a, "company_admin"))
    assert {f["category"] for f in ca.get("/api/v1/findings?module=dns-tls&status=active").json()["items"]} == {"email"}
    assert "email" not in {f["category"] for f in ca.get("/api/v1/findings?module=asm&status=active").json()["items"]}
