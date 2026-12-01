"""Phase 3: vulnerability intelligence, CVE correlation, prioritisation, Nuclei mapping, API security."""
import gzip
import uuid

from sqlalchemy import text

from conftest import login, make_user, owner_engine
from test_asm import FakeDns, unavailable, verified_target

NGINX_CVE = "CVE-2099-0001"


def seed_cve(cve_id=NGINX_CVE, vendor="f5", product="nginx", end_excl="1.27.4", kev=True, epss=0.97, start_incl="1.20.0"):
    with owner_engine.connect() as c:
        c.execute(text("DELETE FROM cves WHERE id=:i"), {"i": cve_id})
        c.execute(text("INSERT INTO cves (id, published, description, cvss_version, cvss_score, cvss_severity, cvss_vector, references_) "
                       "VALUES (:i, now(), 'Test vulnerability in nginx. Allows bad things.', '3.1', 7.5, 'HIGH', 'CVSS:3.1/AV:N', "
                       "'[{\"url\":\"https://example.org/exploit\",\"tags\":[\"Exploit\"]}]')"), {"i": cve_id})
        c.execute(text("INSERT INTO cve_products (cve_id, part, vendor, product, version, version_start_including, version_end_excluding, criteria) "
                       "VALUES (:i, 'a', :v, :p, '*', :s, :e, :crit)"),
                  {"i": cve_id, "v": vendor, "p": product, "s": start_incl, "e": end_excl, "crit": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*"})
        c.execute(text("DELETE FROM kev WHERE cve_id=:i"), {"i": cve_id})
        if kev:
            c.execute(text("INSERT INTO kev (cve_id, name, date_added, required_action) VALUES (:i, 'Test KEV', current_date, 'Apply updates.')"), {"i": cve_id})
        c.execute(text("INSERT INTO epss (cve_id, score, percentile, as_of) VALUES (:i, :s, :s, current_date) "
                       "ON CONFLICT (cve_id) DO UPDATE SET score = excluded.score, percentile = excluded.percentile"), {"i": cve_id, "s": epss})


def reset_cves():
    with owner_engine.connect() as c:
        c.execute(text("DELETE FROM cves WHERE id LIKE 'CVE-2099-%'"))
        c.execute(text("DELETE FROM kev WHERE cve_id LIKE 'CVE-2099-%'"))


def web_asset(tenant, value="https://www.example.com", criticality="medium"):
    with owner_engine.connect() as c:
        return c.execute(text("INSERT INTO assets (tenant_id, kind, value, attribution, confidence, criticality) "
                              "VALUES (:t, 'web', :v, 'confirmed', 90, :c) RETURNING id"), {"t": tenant, "v": value, "c": criticality}).scalar()


def software(tenant, asset, version, *, backport=False, vendor="f5", product="nginx"):
    with owner_engine.connect() as c:
        c.execute(text("DELETE FROM software WHERE asset_id=:a"), {"a": asset})
        c.execute(text("INSERT INTO software (tenant_id, asset_id, vendor, product, display_name, version, source, raw, backport_hint) "
                       "VALUES (:t, :a, :v, :p, 'nginx', :ver, 'header:server', :raw, :b)"),
                  {"t": tenant, "a": asset, "v": vendor, "p": product, "ver": version, "raw": f"server: nginx/{version}", "b": backport})


# ------------------------------------------------------------------ units
def test_version_comparison_and_ranges():
    from app.intel.versions import compare, in_range

    assert compare("1.27.3", "1.27.4") < 0 and compare("1.10.0", "1.9.9") > 0
    assert compare("1.0.2k", "1.0.2l") < 0 and compare("1.0.2", "1.0.2k") < 0
    assert compare("8.2p1", "8.9p1") < 0 and compare("2.0rc1", "2.0") < 0
    assert in_range("1.27.3", start_incl="1.20.0", end_excl="1.27.4")
    assert not in_range("1.27.4", start_incl="1.20.0", end_excl="1.27.4")
    assert not in_range("1.19.9", start_incl="1.20.0", end_excl="1.27.4")
    assert in_range("2.4.49", exact="2.4.49") and not in_range("2.4.50", exact="2.4.49")


def test_software_identification_and_backport_hints():
    from app.intel import products

    items = products.merge(products.from_headers("Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f", "PHP/7.4.3"))
    by = {i.key: i for i in items}
    assert by["apache_httpd"].version == "2.4.41" and by["apache_httpd"].backport_hint
    assert by["openssl"].version == "1.1.1f" and by["php"].version == "7.4.3"
    ssh = products.from_banner("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5")[0]
    assert ssh.key == "openssh" and ssh.version == "8.2p1" and ssh.backport_hint
    assert products.from_httpx_tech(["Nginx:1.27.3"])[0].version == "1.27.3"
    assert products.from_portal("Fortinet FortiGate SSL VPN")[0].key == "fortios"


def test_feed_parsers():
    from app.intel import feeds

    item = {"cve": {"id": "CVE-2099-1234", "published": "2099-01-01T00:00:00.000", "lastModified": "2099-01-02T00:00:00.000",
                    "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "Bug."}],
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N"}}]},
                    "weaknesses": [{"description": [{"value": "CWE-787"}]}],
                    "references": [{"url": "https://x", "tags": ["Exploit"]}],
                    "configurations": [
                        {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.4.51"},
                                                 {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"}]}]},
                        {"operator": "AND", "nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:o:vendor:firmware:1.0:*:*:*:*:*:*:*"}]}]}]}}
    cve, prods = feeds.parse_nvd_cve(item)
    assert float(cve["cvss_score"]) == 9.8 and cve["cvss_severity"] == "CRITICAL" and cve["cwe"] == ["CWE-787"]
    assert len(prods) == 1 and prods[0]["product"] == "http_server" and prods[0]["version_end_excluding"] == "2.4.51"
    kev = feeds.parse_kev({"vulnerabilities": [{"cveID": "CVE-2099-1234", "dateAdded": "2099-01-03", "knownRansomwareCampaignUse": "Known"}]})
    assert kev[0]["ransomware_use"] == "Known" and str(kev[0]["date_added"]) == "2099-01-03"
    as_of, rows = feeds.parse_epss(gzip.compress(b"#model_version:v2025,score_date:2099-01-04T00:00:00+0000\ncve,epss,percentile\nCVE-2099-1234,0.91,0.99\n"))
    assert str(as_of) == "2099-01-04" and rows == [("CVE-2099-1234", "0.91", "0.99")]


def test_priority_is_explainable():
    from app.intel.priority import compute, severity_from_cvss

    hi, f = compute(cvss=9.8, epss_percentile=0.99, kev=True, exploit_reference=True, internet_facing=True, criticality="critical", vuln_status="confirmed_vulnerable")
    lo, _ = compute(cvss=5.0, epss_percentile=0.1, kev=False, exploit_reference=False, internet_facing=True, criticality="low", vuln_status="needs_verification")
    assert hi == 100 and lo < 40 and f["kev"] == 20 and f["inputs"]["criticality"] == "critical"
    assert severity_from_cvss("MEDIUM", 5.5, kev=True) == "high"


# ------------------------------------------------------------------ correlation
def test_correlation_classification_and_fixed_verification(tenant_a):
    from app.db import scoped_tx
    from app.intel.correlate import correlate

    reset_cves()
    seed_cve()
    asset = web_asset(tenant_a)
    software(tenant_a, asset, "1.27.3")
    with scoped_tx("tenant", tenant_a) as db:
        assert correlate(db, tenant_a)["new"] == 1
    with owner_engine.connect() as c:
        f = c.execute(text("SELECT vuln_status, confidence, severity, priority, cve_id FROM findings WHERE tenant_id=:t"), {"t": tenant_a}).one()
    assert f.vuln_status == "potentially_affected" and f.confidence == "firm" and f.cve_id == NGINX_CVE and f.severity == "high"
    assert f.priority == 78  # 7.5*4.5 + 0.97*20 + KEV 20 + exposure 10 - 5 (version-only evidence)

    software(tenant_a, asset, "1.27.3", backport=True)
    with scoped_tx("tenant", tenant_a) as db:
        correlate(db, tenant_a)
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT vuln_status FROM findings WHERE tenant_id=:t"), {"t": tenant_a}).scalar() == "potentially_affected"
    # (evidence strength never silently decreases on an existing finding)

    software(tenant_a, asset, "1.27.5")  # upgraded outside the affected range
    with scoped_tx("tenant", tenant_a) as db:
        assert correlate(db, tenant_a)["resolved"] == 1
    with owner_engine.connect() as c:
        r = c.execute(text("SELECT status, vuln_status FROM findings WHERE tenant_id=:t"), {"t": tenant_a}).one()
    assert r.status == "resolved" and r.vuln_status == "fixed_verified"


def test_backport_and_versionless_need_verification(tenant_a):
    from app.db import scoped_tx
    from app.intel.correlate import correlate

    reset_cves()
    seed_cve()                               # KEV, nginx 1.20.0 – <1.27.4
    seed_cve("CVE-2099-0002", kev=False)     # not KEV, same range
    deb = web_asset(tenant_a, "https://deb.example.com")
    software(tenant_a, deb, "1.27.3", backport=True)
    nover = web_asset(tenant_a, "https://noversion.example.com")
    software(tenant_a, nover, None)
    with scoped_tx("tenant", tenant_a) as db:
        correlate(db, tenant_a)
    with owner_engine.connect() as c:
        rows = {(r.location, r.vuln_status, r.confidence) for r in c.execute(
            text("SELECT location, vuln_status, confidence FROM findings WHERE tenant_id=:t"), {"t": tenant_a})}
    assert rows == {
        ("https://deb.example.com#CVE-2099-0001", "needs_verification", "tentative"),
        ("https://deb.example.com#CVE-2099-0002", "needs_verification", "tentative"),
        ("https://noversion.example.com#CVE-2099-0001", "needs_verification", "tentative"),  # KEV only when no version
    }
    reset_cves()


def test_nuclei_confirmation_upgrades_and_hides_extracted_values(tenant_a):
    from app.db import scoped_tx
    from app.intel.correlate import correlate
    from app.models.asm import Asset
    from app.scanning.findings_engine import apply_observations
    from app.scanning.vulns import nuclei_observations

    reset_cves()
    seed_cve()
    asset_id = web_asset(tenant_a, "https://n.example.com")
    software(tenant_a, asset_id, "1.27.3")
    with scoped_tx("tenant", tenant_a) as db:
        correlate(db, tenant_a)
    rows = [{"template-id": "CVE-2099-0001", "matched-at": "https://n.example.com/x", "extracted-results": ["AKIASECRETVALUE"],
             "info": {"name": "nginx test vuln", "severity": "high", "classification": {"cve-id": ["cve-2099-0001"]}}},
            {"template-id": "exposed-config", "matched-at": "https://n.example.com/config.json",
             "info": {"name": "Exposed config", "severity": "medium", "description": "Config file exposed."}}]
    with scoped_tx("tenant", tenant_a) as db:
        webs = {"https://n.example.com": db.get(Asset, asset_id)}
        obs, missing = nuclei_observations(db, rows, webs)
        assert not missing and len(obs) == 2
        apply_observations(db, tenant_a, None, obs, {("web", "https://n.example.com"): asset_id})
    with owner_engine.connect() as c:
        st = c.execute(text("SELECT vuln_status, confidence FROM findings WHERE tenant_id=:t AND cve_id=:c"), {"t": tenant_a, "c": NGINX_CVE}).one()
        n = c.execute(text("SELECT count(*) FROM findings WHERE tenant_id=:t AND rule_id='nuclei.exposed-config'"), {"t": tenant_a}).scalar()
        dump = c.execute(text("SELECT string_agg(data::text,' ') FROM evidence WHERE tenant_id=:t"), {"t": tenant_a}).scalar()
    assert st.vuln_status == "confirmed_vulnerable" and st.confidence == "confirmed" and n == 1
    assert "AKIASECRETVALUE" not in dump


# ------------------------------------------------------------------ API & gating
def test_active_testing_gate(tenant_a):
    target = verified_target(tenant_a, "gate.example.com")
    admin = make_user(tenant_a, "company_admin")
    c = login(admin)
    r = c.post("/api/v1/scans", json={"profile": "vulnerability", "target_ids": [str(target)]})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "active_testing_disabled"
    body = {"window_enabled": False, "window_days": [0, 1, 2, 3, 4, 5, 6], "window_start": "00:00", "window_end": "23:59",
            "timezone": "UTC", "port_rate": 150, "http_rps": 10, "max_concurrent": 1, "active_testing": True}
    assert c.put("/api/v1/scan-settings", json=body).json()["active_testing"] is True
    assert c.post("/api/v1/scans", json={"profile": "vulnerability", "target_ids": [str(target)]}).status_code == 201


def test_api_discovery_pipeline(tenant_a):
    from app.scanning.pipeline import ScanRun, Toolkit

    target = verified_target(tenant_a)
    with owner_engine.connect() as c:
        sid = c.execute(text("INSERT INTO scans (tenant_id, profile, target_ids, status, started_at) "
                             "VALUES (:t, 'api', ARRAY[:g]::uuid[], 'running', now()) RETURNING id"), {"t": tenant_a, "g": str(target)}).scalar()
    kit = Toolkit(dns=FakeDns(), subfinder=unavailable, dnsx=unavailable, httpx_probe=unavailable, naabu=unavailable,
                  ensure_intel=lambda products: (0, []))
    ScanRun(sid, kit).execute()
    with owner_engine.connect() as c:
        st = c.execute(text("SELECT status, error FROM scans WHERE id=:s"), {"s": sid}).one()
        assert st.status == "completed", st.error
        rules = {r[0] for r in c.execute(text("SELECT rule_id FROM findings WHERE tenant_id=:t"), {"t": tenant_a})}
        apis = c.execute(text("SELECT value, attributes FROM assets WHERE tenant_id=:t AND kind='api'"), {"t": tenant_a}).all()
        eps = {(r.method, r.path): (r.documented, r.auth_required, r.source) for r in c.execute(
            text("SELECT method, path, documented, auth_required, source FROM api_endpoints WHERE tenant_id=:t"), {"t": tenant_a})}
        sw = c.execute(text("SELECT display_name, version FROM software WHERE tenant_id=:t"), {"t": tenant_a}).all()
        dump = c.execute(text("SELECT string_agg(data::text,' ') FROM evidence WHERE tenant_id=:t"), {"t": tenant_a}).scalar()
    for r in ("api.spec_public", "api.auth_not_enforced", "api.graphql_introspection", "api.undocumented_endpoints",
              "api.legacy_version_exposed", "api.sensitive_data_unauth"):
        assert r in rules, f"{r} missing from {sorted(rules)}"
    types = {a.attributes["api_type"] for a in apis}
    assert {"rest", "graphql"} <= types
    assert eps[("GET", "/api/v2/users")] == (True, False, "spec")
    assert eps[("GET", "/api/v1/orders")][0] is False and eps[("GET", "/api/v1/orders")][2] == "javascript"
    assert ("nginx", "1.27.3") in {(s.display_name, s.version) for s in sw}
    assert "a@example.org" not in dump  # personal data is counted, never stored


def test_vulnerability_views_are_tenant_isolated(tenant_a, tenant_b):
    from app.db import scoped_tx
    from app.intel.correlate import correlate

    reset_cves()
    seed_cve()
    for t in (tenant_a, tenant_b):
        a = web_asset(t, f"https://{uuid.uuid4().hex[:6]}.example.com")
        software(t, a, "1.27.3")
        with scoped_tx("tenant", t) as db:
            correlate(db, t)
    ca = login(make_user(tenant_a, "company_admin"))
    v = ca.get("/api/v1/vulnerabilities").json()
    assert len(v["items"]) == 1 and v["summary"]["kev"] == 1
    cve = ca.get(f"/api/v1/intel/cves/{NGINX_CVE}").json()
    assert len(cve["your_assets"]) == 1 and cve["kev"] is True
    assert len(ca.get("/api/v1/software").json()["items"]) == 1
    asset_id = v["items"][0]["asset"]["id"]
    before = v["items"][0]["priority"]
    r = ca.patch(f"/api/v1/assets/{asset_id}/criticality", json={"criticality": "critical"})
    assert r.status_code == 200 and r.json()["findings_reprioritised"] == 1
    assert ca.get("/api/v1/vulnerabilities").json()["items"][0]["priority"] > before or before == 100
    analyst = login(make_user(tenant_a, "security_analyst"))
    assert analyst.patch(f"/api/v1/assets/{asset_id}/criticality", json={"criticality": "low"}).status_code == 403
    assert analyst.post("/api/v1/intel/sync").status_code == 403


def test_engine_runner_handles_large_output_and_fatal_errors(tmp_path, monkeypatch):
    """Regressions: >64 KB of engine output must not stall the run, and a fatal engine error must not
    be read as 'nothing found'."""
    import sys

    import pytest

    from app.scanning import tools

    script = tmp_path / "fake_engine.py"
    script.write_text(
        "import sys, json\n"
        "mode = sys.argv[1]\n"
        "if mode == 'big':\n"
        "    for i in range(5000): print(json.dumps({'i': i, 'pad': 'x' * 40}))\n"
        "else:\n"
        "    sys.stderr.write('[FTL] Could not run engine: templates missing')\n"
    )
    monkeypatch.setattr(tools, "binary", lambda name: sys.executable)
    rows = tools.run("fake", [str(script), "big"], None, timeout=30, should_cancel=lambda: False)
    assert len(rows) == 5000
    with pytest.raises(tools.EngineFailed):
        tools.run("fake", [str(script), "fatal"], None, timeout=30, should_cancel=lambda: False, fatal_marker="[FTL]")


def test_software_not_removed_when_its_source_was_not_examined(tenant_a):
    """Regression: a profile without portal checks must not mark portal-identified software as removed."""
    from app.db import scoped_tx
    from app.intel.products import from_headers, from_portal, merge
    from app.scanning.vulns import upsert_software

    asset = web_asset(tenant_a, "https://vpn.example.com")
    scan = uuid.uuid4()
    with scoped_tx("tenant", tenant_a) as db:
        upsert_software(db, tenant_a, scan, asset, merge(from_portal("Fortinet FortiGate SSL VPN") + from_headers("nginx/1.27.3", None)))
    with scoped_tx("tenant", tenant_a) as db:  # next run: headers examined, portals not
        upsert_software(db, tenant_a, scan, asset, merge(from_headers("nginx/1.27.3", None)), {"header:server", "header:x-powered-by"})
    with owner_engine.connect() as c:
        st = dict(c.execute(text("SELECT product, status FROM software WHERE asset_id=:a"), {"a": asset}).all())
    assert st == {"fortios": "active", "nginx": "active"}
    with scoped_tx("tenant", tenant_a) as db:  # portals examined and gone → removed
        upsert_software(db, tenant_a, scan, asset, merge(from_headers("nginx/1.27.3", None)), {"header:server", "portal"})
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT status FROM software WHERE asset_id=:a AND product='fortios'"), {"a": asset}).scalar() == "removed"
