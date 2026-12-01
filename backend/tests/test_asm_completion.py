"""Phase 2 completion: scan controls, custom profile, exposure/UDP/intel checks, ASM risk."""
import uuid
from datetime import datetime, time, timezone

from sqlalchemy import text

from conftest import audit_rows, login, make_user, owner_engine
from test_asm import FakeDns, unavailable, verified_target


# ------------------------------------------------------------------ scan windows & claim
def test_scan_window_logic():
    from app.scanning.control import Controls, in_window

    weekday_night = Controls(window_enabled=True, window_days=(0, 1, 2, 3, 4), window_start=time(22, 0),
                             window_end=time(5, 0), timezone="Asia/Jakarta")
    # Monday 23:00 WIB (16:00 UTC) → inside; Tuesday 03:00 WIB (Mon 20:00 UTC) → inside (window started Monday)
    assert in_window(weekday_night, datetime(2026, 11, 30, 16, 0, tzinfo=timezone.utc))
    assert in_window(weekday_night, datetime(2026, 11, 30, 20, 0, tzinfo=timezone.utc))
    # Monday 12:00 WIB → outside; Sunday 23:00 WIB (Sun 16:00 UTC) → outside (Sunday not allowed)
    assert not in_window(weekday_night, datetime(2026, 11, 30, 5, 0, tzinfo=timezone.utc))
    assert not in_window(weekday_night, datetime(2026, 11, 29, 16, 0, tzinfo=timezone.utc))
    assert in_window(Controls(), datetime(2026, 11, 30, 5, 0, tzinfo=timezone.utc))


def test_claim_respects_window_and_concurrency(tenant_a):
    from app.scanning.control import claim_next

    with owner_engine.connect() as c:
        c.execute(text("INSERT INTO tenant_scan_settings (tenant_id, window_enabled, window_days, window_start, window_end, timezone) "
                       "VALUES (:t, true, '{6}', '03:00', '03:01', 'UTC')"), {"t": tenant_a})
        sid = c.execute(text("INSERT INTO scans (tenant_id, profile, target_ids, created_at) VALUES (:t, 'quick', '{}', now() - interval '1 day') RETURNING id"),
                        {"t": tenant_a}).scalar()
    claimed = claim_next("test-worker", now=datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc))  # Monday noon
    assert claimed != sid
    with owner_engine.connect() as c:
        row = c.execute(text("SELECT status, waiting_reason FROM scans WHERE id=:s"), {"s": sid}).one()
    assert row.status == "queued" and "scan window" in row.waiting_reason
    # open the window, but occupy the tenant's only concurrency slot
    with owner_engine.connect() as c:
        c.execute(text("UPDATE tenant_scan_settings SET window_enabled=false WHERE tenant_id=:t"), {"t": tenant_a})
        c.execute(text("INSERT INTO scans (tenant_id, profile, target_ids, status, heartbeat_at) VALUES (:t, 'quick', '{}', 'running', now())"), {"t": tenant_a})
    assert claim_next("test-worker") != sid
    with owner_engine.connect() as c:
        assert "already running" in c.execute(text("SELECT waiting_reason FROM scans WHERE id=:s"), {"s": sid}).scalar()
        c.execute(text("UPDATE scans SET status='completed' WHERE tenant_id=:t AND status='running'"), {"t": tenant_a})
    assert claim_next("test-worker") == sid


def test_scan_settings_api_and_isolation(tenant_a, tenant_b):
    admin = make_user(tenant_a, "company_admin")
    analyst = make_user(tenant_a, "security_analyst")
    ca = login(admin)
    body = {"window_enabled": True, "window_days": [0, 1, 2, 3, 4], "window_start": "22:00", "window_end": "05:00",
            "timezone": "Asia/Jakarta", "port_rate": 100, "http_rps": 5, "max_concurrent": 2}
    r = ca.put("/api/v1/scan-settings", json=body)
    assert r.status_code == 200, r.text
    assert r.json()["window_description"].startswith("Mon, Tue, Wed, Thu, Fri 22:00–05:00")
    assert ca.put("/api/v1/scan-settings", json={**body, "timezone": "Mars/Base"}).status_code == 422
    assert ca.put("/api/v1/scan-settings", json={**body, "port_rate": 5000}).status_code == 422
    assert login(analyst).put("/api/v1/scan-settings", json=body).status_code == 403
    assert ca.get(f"/api/v1/scan-settings?tenant_id={tenant_b}").status_code == 403
    assert audit_rows("action = 'scan.settings_updated' AND tenant_id = :t", t=tenant_a)


def test_custom_profile_options(tenant_a):
    target = verified_target(tenant_a, "custom.example.com")
    c = login(make_user(tenant_a, "security_analyst"))
    r = c.post("/api/v1/scans", json={"profile": "custom", "target_ids": [str(target)],
                                      "options": {"dns": True, "web": False, "ports": [22, 443, 8443]}})
    assert r.status_code == 201, r.text
    assert r.json()["options"]["ports"] == [22, 443, 8443] and r.json()["options"]["dns"] is True
    bad = c.post("/api/v1/scans", json={"profile": "custom", "target_ids": [str(target)], "options": {"ports": [0, 70000]}})
    assert bad.status_code == 422
    from app.scanning.profiles import resolve

    eff = resolve("custom", r.json()["options"])
    assert eff["ports"] == [22, 443, 8443] and eff["web"] is False and eff["dns"] is True
    assert resolve("quick", {"udp": True})["udp"] is False  # built-in profiles ignore overrides


# ------------------------------------------------------------------ intelligence parsers
def test_rdap_and_ct_parsers():
    from app.scanning import intel

    dom = intel.parse_rdap_domain({
        "events": [{"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
                   {"eventAction": "expiration", "eventDate": "2027-01-01T00:00:00Z"}],
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar"]]]}],
        "nameservers": [{"ldhName": "NS1.EXAMPLE.NET."}], "status": ["client transfer prohibited"]})
    assert dom["registrar"] == "Example Registrar" and dom["expires"].startswith("2027") and dom["nameservers"] == ["ns1.example.net"]
    ip = intel.parse_rdap_ip({"name": "AMAZON-ZONE", "handle": "NET-1", "country": "US", "startAddress": "3.0.0.0",
                              "endAddress": "3.255.255.255", "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Amazon Technologies Inc."]]]}]})
    assert intel.provider_from_org(ip["organization"], ip["network_name"])["provider"] == "Amazon Web Services"
    ct = intel.parse_ct([
        {"id": 2, "issuer_name": "C=US, O=Let's Encrypt", "not_before": "2026-11-20T00:00:00", "not_after": "2027-02-18T00:00:00",
         "name_value": "example.com\nwww.example.com\n*.api.example.com"},
        {"id": 1, "issuer_name": "x", "not_before": "2026-10-01T00:00:00", "not_after": "2026-12-30T00:00:00",
         "name_value": "example.com\nexample-partner.co.id"}], "example.com", now=datetime(2026, 11, 30, tzinfo=timezone.utc))
    assert ct["latest_id"] == 2 and "api.example.com" in ct["names_in_domain"]
    assert ct["related_domains"] == ["example-partner.co.id"]
    assert intel.provider_from_cname("assets.example.com.s3.amazonaws.com")["type"] == "cloud_storage"
    assert intel.provider_from_cname("myapp.azurewebsites.net")["provider"] == "Azure App Service"
    assert intel.provider_from_cname("cdn.example.org") is None


def test_udp_closed_port_is_positive_evidence_and_silence_is_not():
    from app.scanning import udp

    state, _ = udp.udp_exchange("127.0.0.1", 9, b"x", timeout=1)  # nothing listens on discard/udp in the container
    assert state == "closed"
    obs, present = udp.check_ntp("127.0.0.1")
    assert not present and obs and obs[0].outcome == "pass" and "ICMP" in obs[0].evidence["state"]


# ------------------------------------------------------------------ pipeline with exposure checks
def test_full_pipeline_detects_web_exposure_without_storing_secrets(tenant_a):
    from app.scanning.pipeline import ScanRun, Toolkit

    target = verified_target(tenant_a)
    with owner_engine.connect() as c:
        scan_id = c.execute(text("INSERT INTO scans (tenant_id, profile, target_ids, status, started_at) "
                                 "VALUES (:t, 'full', ARRAY[:g]::uuid[], 'running', now()) RETURNING id"),
                            {"t": tenant_a, "g": str(target)}).scalar()
    kit = Toolkit(dns=FakeDns(), subfinder=unavailable, dnsx=unavailable, httpx_probe=unavailable, naabu=unavailable,
                  rdap_domain=lambda d: {"registrar": "Test Registrar", "expires": "2026-12-10T00:00:00Z", "created": None,
                                         "updated": None, "status": [], "nameservers": []},
                  rdap_ip=lambda ip: {"network_name": "TEST-NET", "organization": "Example Hosting", "country": "ID"},
                  ct_lookup=lambda d: {"certificates_seen": 1, "recent": [], "latest_id": 1, "names_in_domain": [d],
                                       "related_domains": ["partner.example"]},
                  ensure_intel=lambda products: (0, []))
    ScanRun(scan_id, kit).execute()
    with owner_engine.connect() as c:
        st = c.execute(text("SELECT status, error FROM scans WHERE id=:s"), {"s": scan_id}).one()
        assert st.status == "completed", st.error
        rules = {r[0] for r in c.execute(text("SELECT rule_id FROM findings WHERE tenant_id=:t"), {"t": tenant_a})}
        dump = c.execute(text("SELECT string_agg(data::text, ' ') FROM evidence WHERE tenant_id=:t"), {"t": tenant_a}).scalar()
        dom = c.execute(text("SELECT attributes FROM assets WHERE tenant_id=:t AND kind='domain'"), {"t": tenant_a}).scalar()
        risk = c.execute(text("SELECT max(risk_score) FROM assets WHERE tenant_id=:t"), {"t": tenant_a}).scalar()
    for expected in ("exposure.env_file", "exposure.git_repo", "http.cors_credentials", "web.remote_access_portal", "dns.domain_expiring"):
        assert expected in rules, f"{expected} missing from {sorted(rules)}"
    assert "supersecretvalue" not in dump and "abc123secret" not in dump
    assert "DB_PASSWORD" in dump  # variable names are kept as evidence, values are not
    assert dom["registrar"] == "Test Registrar" and dom["related_domains"] == ["partner.example"]
    assert risk and risk >= 95  # critical .env exposure drives the web asset's risk


def test_attack_surface_summary(tenant_a, tenant_b):
    from app.db import scoped_tx
    from app.scanning.checks import Observation
    from app.scanning.findings_engine import apply_observations, recompute_asset_risk

    with owner_engine.connect() as c:
        aid = c.execute(text("INSERT INTO assets (tenant_id, kind, value, attribution, confidence, attributes) VALUES "
                             "(:t, 'subdomain', 'shop.example.com', 'confirmed', 90, "
                             "'{\"provider\": {\"provider\": \"Shopify\", \"type\": \"saas\", \"evidence\": \"CNAME\"}, \"provider_name\": \"Shopify\"}') RETURNING id"),
                        {"t": tenant_a}).scalar()
    with scoped_tx("tenant", tenant_a) as db:
        apply_observations(db, tenant_a, None, [Observation("net.exposed_database", "subdomain", "shop.example.com",
                                                            "1.2.3.4:6379/tcp", "fail", {})], {("subdomain", "shop.example.com"): aid})
        recompute_asset_risk(db, tenant_a)
    c = login(make_user(tenant_a, "company_admin"))
    s = c.get("/api/v1/assets/attack-surface").json()
    assert s["categories"]["network"]["score"] == 20 and s["overall"]["score"] == 20
    assert s["third_parties"][0]["provider"] == "Shopify"
    assert any(x["value"] == "shop.example.com" for x in s["shadow_it"])
    assert s["top_assets"][0]["value"] == "shop.example.com"
    other = login(make_user(tenant_b, "company_admin")).get("/api/v1/assets/attack-surface").json()
    assert other["third_parties"] == [] and other["top_assets"] == []
