"""Nmap service/version detection: safe arguments, XML parsing, product identification, pipeline and CVE correlation."""
from sqlalchemy import text

from conftest import owner_engine
from test_asm import FakeDns, unavailable, verified_target
from test_vuln_api import reset_cves, seed_cve

SAMPLE = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sT -sV" version="7.93">
<host><status state="up"/>
<address addr="203.0.113.10" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
  <service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu 3ubuntu0.10" extrainfo="Ubuntu Linux; protocol 2.0" ostype="Linux" method="probed" conf="10">
    <cpe>cpe:/a:openbsd:openssh:8.9p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
<port protocol="tcp" portid="3306"><state state="open" reason="syn-ack"/>
  <service name="mysql" product="MySQL" version="8.0.36" method="probed" conf="10"><cpe>cpe:/a:mysql:mysql:8.0.36</cpe></service></port>
<port protocol="tcp" portid="8081"><state state="open" reason="syn-ack"/><service name="blackice-icecap" method="table" conf="3"/></port>
<port protocol="tcp" portid="25"><state state="filtered" reason="no-response"/><service name="smtp" method="table" conf="3"/></port>
</ports></host>
</nmaprun>"""


def test_nmap_arguments_are_safe():
    from app.scanning.tools import nmap_args

    args = nmap_args("203.0.113.10", [443, 22, 22], rate=5)
    assert args[:5] == ["-sT", "-sV", "--unprivileged", "-Pn", "-n"]       # connect scan, no raw sockets, no DNS
    assert "22,443" in args and args[-1] == "203.0.113.10"
    assert args[args.index("--max-rate") + 1] == "10"                           # floor
    joined = " ".join(args)
    for forbidden in ("--script", "-sC", "-A", "-O", "-sS", "-sU", "--privileged"):
        assert forbidden not in args, forbidden
    assert "-oX -" in joined


def test_parse_nmap_xml():
    from app.scanning.tools import parse_nmap_xml

    out = parse_nmap_xml(SAMPLE)
    ports = out["203.0.113.10"]
    assert set(ports) == {22, 3306, 8081}                                       # filtered port dropped
    assert ports[22]["product"] == "OpenSSH" and ports[22]["method"] == "probed"
    assert ports[22]["cpe"] == ["cpe:/a:openbsd:openssh:8.9p1", "cpe:/o:linux:linux_kernel"]
    assert ports[8081]["method"] == "table" and ports[8081]["product"] is None
    assert parse_nmap_xml("") == {} and parse_nmap_xml("<nmaprun><host") == {}  # truncated output (timeout)


def test_identification_from_nmap():
    from app.intel import products
    from app.scanning.tools import parse_nmap_xml

    ports = parse_nmap_xml(SAMPLE)["203.0.113.10"]
    ssh = products.from_nmap(ports[22])
    assert [(i.key, i.version, i.backport_hint, i.source) for i in ssh] == [("openssh", "8.9p1", True, "nmap")]
    mysql = products.from_nmap(ports[3306])
    assert len(mysql) == 1 and mysql[0].key == "cpe:mysql:mysql" and mysql[0].version == "8.0.36"
    assert mysql[0].product.cpes == (("mysql", "mysql"),) and mysql[0].product.display == "MySQL"
    assert products.from_nmap(ports[8081]) == []                                # port-table guess is not evidence
    pg = products.from_nmap({"method": "probed", "product": "PostgreSQL DB", "version": "9.6.0 or later",
                             "cpe": ["cpe:/a:postgresql:postgresql"]})
    assert [(i.key, i.version) for i in pg] == [("cpe:postgresql:postgresql", None)]   # a range is not a version
    ng = products.from_nmap({"method": "probed", "product": "nginx", "version": "1.24.0", "cpe": ["cpe:/a:igor_sysoev:nginx:1.24.0"]})
    assert [(i.key, i.version) for i in ng] == [("nginx", "1.24.0")]                  # legacy Nmap CPE vendor
    assert products.from_nmap({"method": "probed", "product": "x", "cpe": ["cpe:/a:Bad Vendor;drop:x"]}) == []


def test_nmap_refuses_private_addresses(monkeypatch):
    from app.scanning import tools

    calls = []
    monkeypatch.setattr(tools, "run_raw", lambda *a, **k: calls.append(a) or "")
    monkeypatch.setattr("app.scanning.scope.private_allowed", lambda: False)
    tools.nmap_services({"10.0.0.5": {22}, "127.0.0.1": {80}, "not-an-ip": {1}}, lambda: False)
    assert calls == []


def test_pipeline_service_detection_and_cve_correlation(tenant_a):
    from app.scanning.pipeline import ScanRun, Toolkit

    reset_cves()
    seed_cve("CVE-2099-0002", vendor="mysql", product="mysql", start_incl="8.0.0", end_excl="8.0.40", kev=False, epss=0.2)
    target = verified_target(tenant_a)
    with owner_engine.connect() as c:
        sid = c.execute(text("INSERT INTO scans (tenant_id, profile, target_ids, status, started_at, options) VALUES "
                             "(:t, 'custom', ARRAY[:g]::uuid[], 'running', now(), CAST(:o AS jsonb)) RETURNING id"),
                        {"t": tenant_a, "g": str(target),
                         "o": '{"ports": [3306], "services": true, "web": false, "tls": false, "software": true}'}).scalar()
    seen = {}

    def fake_naabu(ips, ports, should_cancel, rate=150):
        return {ip: {3306} for ip in ips}

    def fake_nmap(open_ports, should_cancel, rate=150):
        seen.update(open_ports)
        return {ip: {3306: {"service": "mysql", "product": "MySQL", "version": "8.0.36", "extrainfo": None,
                            "method": "probed", "conf": 10, "cpe": ["cpe:/a:mysql:mysql:8.0.36"]}} for ip in open_ports}

    kit = Toolkit(dns=FakeDns(), subfinder=unavailable, dnsx=unavailable, httpx_probe=unavailable, naabu=fake_naabu,
                  nmap=fake_nmap, banner=lambda ip, port: None, ensure_intel=lambda products: (0, []))
    ScanRun(sid, kit).execute()
    assert seen and all(p == {3306} for p in seen.values())                    # only ports found open are probed
    with owner_engine.connect() as c:
        st = c.execute(text("SELECT status, error FROM scans WHERE id=:s"), {"s": sid}).one()
        assert st.status == "completed", st.error
        svc = c.execute(text("SELECT attributes FROM assets WHERE tenant_id=:t AND kind='service'"), {"t": tenant_a}).scalars().all()
        sw = c.execute(text("SELECT vendor, product, display_name, version, source FROM software WHERE tenant_id=:t"), {"t": tenant_a}).all()
        cves = c.execute(text("SELECT title FROM findings WHERE tenant_id=:t AND rule_id='cve'"), {"t": tenant_a}).scalars().all()
        events = " ".join(c.execute(text("SELECT message FROM scan_events WHERE scan_id=:s"), {"s": sid}).scalars().all())
    assert any(a.get("product") == "MySQL" and a.get("detected_by") == "nmap" for a in svc)
    assert ("mysql", "mysql", "MySQL", "8.0.36", "nmap") in [tuple(r) for r in sw]
    assert any("CVE-2099-0002" in r for r in cves), cves
    assert "Service detection complete: 1 product(s) identified" in events
    reset_cves()


def test_nmap_unavailable_does_not_fail_the_scan(tenant_a):
    from app.scanning.pipeline import ScanRun, Toolkit

    target = verified_target(tenant_a)
    with owner_engine.connect() as c:
        sid = c.execute(text("INSERT INTO scans (tenant_id, profile, target_ids, status, started_at, options) VALUES "
                             "(:t, 'custom', ARRAY[:g]::uuid[], 'running', now(), CAST(:o AS jsonb)) RETURNING id"),
                        {"t": tenant_a, "g": str(target), "o": '{"ports": [3306], "services": true, "web": false, "tls": false}'}).scalar()
    kit = Toolkit(dns=FakeDns(), subfinder=unavailable, dnsx=unavailable, httpx_probe=unavailable,
                  naabu=lambda ips, *a, **k: {ip: {3306} for ip in ips}, nmap=unavailable, banner=lambda ip, port: None,
                  ensure_intel=lambda products: (0, []))
    ScanRun(sid, kit).execute()
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT status FROM scans WHERE id=:s"), {"s": sid}).scalar() == "completed"
        msgs = c.execute(text("SELECT message FROM scan_events WHERE scan_id=:s"), {"s": sid}).scalars().all()
    assert any("nmap unavailable" in m for m in msgs)
