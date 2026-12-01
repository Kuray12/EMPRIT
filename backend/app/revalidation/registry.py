"""Validator registry. Every catalogue rule names a validator key (rules.py); dynamic findings use
``cve.version`` (version re-fingerprint) or ``nuclei.template`` (same template, same target).

A validator returns one of:
  fixed        — the targeted check ran to completion and the issue is absent (positive evidence)
  present      — the issue was observed again
  inconclusive — the check could not complete (timeout, unreachable, version hidden, engine error…)
Only ``fixed`` can resolve a finding.
"""
from __future__ import annotations

import base64
import hashlib
import socket
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from ..scanning import api_discovery, checks, exposure, udp
from ..scanning.checks import Observation
from ..scanning.scope import Scope, is_public, public_ips


@dataclass
class Target:
    tenant_id: uuid.UUID
    rule_id: str
    location: str
    asset_kind: str | None
    asset_value: str | None
    scheme: str | None
    host: str | None
    port: int | None
    path: str
    ip: str | None
    scope: Scope
    details: dict = field(default_factory=dict)
    cve_id: str | None = None
    source_engine: str | None = None
    http_rps: int = 10
    active_testing: bool = False
    known_open_ports: list[int] = field(default_factory=list)


@dataclass
class Result:
    outcome: str              # fixed | present | inconclusive
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Validator:
    key: str
    description: str
    run: Callable[[Target], Result]
    active: bool = False


VALIDATORS: dict[str, Validator] = {}


def register(key: str, description: str, *, active: bool = False):
    def deco(fn: Callable[[Target], Result]) -> Callable[[Target], Result]:
        VALIDATORS[key] = Validator(key, description, fn, active)
        return fn
    return deco


INCONCLUSIVE_NO_RESULT = "The check could not complete (no response, timeout or unreachable endpoint); the finding is not resolved."


def from_observations(t: Target, obs: list[Observation], *, location: str | None = None) -> Result:
    loc = location or t.location
    match = [o for o in obs if o.rule_id == t.rule_id and o.location == loc]
    if not match:
        return Result("inconclusive", INCONCLUSIVE_NO_RESULT)
    o = match[0]
    if o.outcome == "fail":
        return Result("present", "The issue was observed again by the targeted check.", o.evidence)
    return Result("fixed", "The targeted check completed and the issue is no longer present.", o.evidence)


def _need(t: Target, *attrs: str) -> Result | None:
    if "ip" in attrs and t.host and not t.ip:
        return Result("inconclusive", f"{t.host} no longer resolves to an address inside verified scope (the asset may have moved or "
                                      "been decommissioned). The validator does not contact out-of-scope addresses; confirm with a new scan.",
                      )
    if any(getattr(t, a) in (None, "") for a in attrs):
        return Result("inconclusive", "The finding location could not be mapped to a reachable endpoint in verified scope.")
    return None


# ------------------------------------------------------------------ HTTP / TLS (catalogue checks re-run on one endpoint)
@register("http.header.hsts", "Inspect Strict-Transport-Security on a fresh HTTPS response")
@register("http.header.csp", "Inspect Content-Security-Policy on a fresh HTML response")
@register("http.header.xcto", "Inspect X-Content-Type-Options")
@register("http.header.framing", "Inspect X-Frame-Options / CSP frame-ancestors")
@register("http.header.disclosure", "Inspect Server / X-Powered-By for version strings")
@register("http.cookie.flags", "Inspect Set-Cookie attributes (values are never stored)")
@register("http.content.directory_listing", "Inspect the response for an automatic directory index")
@register("cloud.bucket", "Request the bucket URL and check for a public object listing")
def v_https(t: Target) -> Result:
    if (r := _need(t, "host", "ip", "port")):
        return r
    obs, _ = checks.audit_https(t.host, t.ip, t.port)  # type: ignore[arg-type]
    return from_observations(t, obs)


@register("http.redirect.https", "Request http:// and check for a redirect to https://")
def v_redirect(t: Target) -> Result:
    if (r := _need(t, "host", "ip")):
        return r
    return from_observations(t, checks.audit_http_redirect(t.host, t.ip, t.port or 80))  # type: ignore[arg-type]


@register("tls.certificate", "Fresh TLS handshake: certificate validity, chain, hostname and expiry")
@register("tls.protocols", "Attempt TLS 1.0 / 1.1 handshakes")
def v_tls(t: Target) -> Result:
    if (r := _need(t, "host", "ip", "port")):
        return r
    obs, _ = checks.audit_tls(t.host, t.ip, t.port)  # type: ignore[arg-type]
    return from_observations(t, obs)


@register("http.sri", "Re-fetch the page, check integrity attributes and verify each hash against the served file")
def v_sri(t: Target) -> Result:
    if (r := _need(t, "host", "ip", "port")):
        return r
    page = checks.fetch(t.scheme or "https", t.host, t.ip, t.port)  # type: ignore[arg-type]
    if page is None or not (200 <= page.status < 300):
        return Result("inconclusive", INCONCLUSIVE_NO_RESULT)
    resources = checks.cross_origin_resources(page.body, t.host)  # type: ignore[arg-type]
    report, broken = [], False
    for res in resources:
        entry = {"url": res["url"], "integrity": res["integrity"], "verified": None}
        if not res["integrity"]:
            broken = True
        else:
            entry["verified"] = verify_integrity(res["url"], res["integrity"])
            if entry["verified"] is False:
                broken = True
            elif entry["verified"] is None:
                report.append(entry)
                return Result("inconclusive", f"Could not download {res['url']} to verify its integrity hash.", {"resources": report})
        report.append(entry)
    ev = {"url": page.url, "cross_origin_resources": len(resources), "resources": report}
    if broken:
        return Result("present", "At least one cross-origin resource has no integrity attribute or a hash that does not match the served file.", ev)
    return Result("fixed", "Every cross-origin script/stylesheet has an integrity attribute whose hash matches the served file.", ev)


def verify_integrity(url: str, integrity: str) -> bool | None:
    """Download a publicly referenced third-party resource (public addresses only, 2 MB cap) and
    compare it with every hash in the integrity attribute. None = could not download."""
    u = urlparse(url if not url.startswith("//") else "https:" + url)
    if not u.hostname:
        return None
    ips = public_ips(u.hostname)
    if not ips:
        return None
    r = checks.fetch(u.scheme or "https", u.hostname, ips[0], u.port or (443 if (u.scheme or "https") == "https" else 80),
                     (u.path or "/") + (f"?{u.query}" if u.query else ""), timeout=10)
    if r is None or r.status != 200 or len(r.body) >= checks.BODY_LIMIT:
        # BODY_LIMIT truncation would make the hash meaningless
        return None if r is None or r.status != 200 else _hash_large(u, ips[0], integrity)
    return _matches(r.body, integrity)


def _hash_large(u, ip: str, integrity: str) -> bool | None:
    """Re-download a large resource from the SAME validated public address (never a second DNS
    resolution: that would let a rebinding name redirect the validator to internal services)."""
    import time

    import httpx

    scheme = u.scheme or "https"
    port = u.port or (443 if scheme == "https" else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    try:
        url = checks._ip_url(scheme, ip, port, path)
    except checks.UnsafePath:
        return None
    hdrs = {"Host": u.hostname if port in (80, 443) else f"{u.hostname}:{port}", "User-Agent": checks.USER_AGENT}
    ext = {"sni_hostname": u.hostname} if scheme == "https" else {}
    deadline = time.monotonic() + 30
    try:
        # pinned connection; content is compared by hash, so certificate validity is not relied on
        with httpx.Client(verify=False, timeout=15, follow_redirects=False, trust_env=False) as c:  # nosec B501
            with c.stream("GET", url, headers=hdrs, extensions=ext) as r:
                if r.status_code != 200:
                    return None
                body = b""
                for chunk in r.iter_bytes():
                    body += chunk
                    if len(body) > 2_000_000 or time.monotonic() > deadline:
                        return None
        return _matches(body, integrity)
    except httpx.HTTPError:
        return None


def _matches(body: bytes, integrity: str) -> bool:
    for token in integrity.split():
        algo, _, b64 = token.partition("-")
        if algo in ("sha256", "sha384", "sha512") and base64.b64encode(hashlib.new(algo, body).digest()).decode() == b64.split("?")[0]:
            return True
    return False


# ------------------------------------------------------------------ DNS / email / registration
@register("dns.spf", "Query TXT for SPF")
@register("dns.dmarc", "Query _dmarc TXT for DMARC")
@register("dns.caa", "Query CAA")
@register("dns.dnssec", "Query DS at the parent zone")
def v_dns(t: Target) -> Result:
    domain = t.asset_value or t.location
    obs, _ = checks.audit_domain(domain, checks.SystemDns())
    return from_observations(t, obs, location=domain)


@register("dns.cname_target", "Resolve the CNAME and its target")
def v_cname(t: Target) -> Result:
    host = t.asset_value or t.location
    obs, _ = checks.audit_cname(host, checks.SystemDns(), t.asset_kind or "subdomain")
    if not obs:
        try:
            cname = checks.SystemDns().query(host, "CNAME")
        except checks.DnsLookupError:
            return Result("inconclusive", "DNS lookup failed.")
        if cname == [] or cname is None:
            return Result("fixed", "The host no longer has a CNAME record.", {"host": host, "cname": None})
    return from_observations(t, obs, location=host)


@register("dns.rdap_expiry", "Query RDAP for the registration expiry date")
def v_rdap(t: Target) -> Result:
    from ..scanning import intel

    domain = t.asset_value or t.location
    reg = intel.rdap_domain(domain)
    days = intel.days_until((reg or {}).get("expires"))
    if days is None:
        return Result("inconclusive", "RDAP did not return an expiry date.")
    ev = {"domain": domain, "expires": reg["expires"], "days_left": days, "registrar": reg.get("registrar")}  # type: ignore[index]
    return Result("present" if days <= 30 else "fixed", f"Registration expires in {days} day(s).", ev)


# ------------------------------------------------------------------ network
def _tcp(ip: str, port: int, timeout: float = 3.0) -> str:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "silent"


@register("net.port.closed", "Targeted TCP connect to the exposed port")
def v_port(t: Target) -> Result:
    if (r := _need(t, "ip", "port")):
        return r
    state = _tcp(t.ip, t.port)  # type: ignore[arg-type]
    ev = {"ip": t.ip, "port": t.port, "protocol": "tcp", "state": state}
    if state == "open":
        return Result("present", "The port still accepts TCP connections from the internet.", ev)
    if state == "closed":
        return Result("fixed", "The host actively refused the connection (port closed).", ev)
    # Silence is only evidence of filtering if the host is demonstrably reachable on another port.
    for p in [x for x in t.known_open_ports if x != t.port][:5] + [443, 80]:
        if _tcp(t.ip, p) == "open":  # type: ignore[arg-type]
            ev["host_reachable_via"] = p
            ev["state"] = "filtered"
            return Result("fixed", f"The port no longer answers while the host is reachable on port {p} (filtered).", ev)
    return Result("inconclusive", "No response and the host could not be reached on any other port; filtering cannot be distinguished from an outage.", ev)


@register("net.udp.dns_recursion", "One recursive DNS query to the resolver")
@register("net.udp.ntp", "One NTP client request")
@register("net.udp.snmp", "One SNMPv3 discovery request (no credentials)")
def v_udp(t: Target) -> Result:
    if (r := _need(t, "ip", "port")):
        return r
    fn = {53: udp.check_dns, 123: udp.check_ntp, 161: udp.check_snmp}.get(t.port)  # type: ignore[arg-type]
    if fn is None:
        return Result("inconclusive", "Unsupported UDP service.")
    obs, _ = fn(t.ip)  # type: ignore[arg-type]
    match = [o for o in obs if o.rule_id == t.rule_id]
    if not match:
        return Result("inconclusive", "UDP silence cannot distinguish a closed port from a filtered one; the finding is not resolved.")
    o = match[0]
    return Result("present" if o.outcome == "fail" else "fixed",
                  "The service still responds." if o.outcome == "fail" else "Positive evidence: ICMP port-unreachable or recursion refused.", o.evidence)


# ------------------------------------------------------------------ web exposure & portals
@register("exposure.path", "Request the exposed path again (content verified by markers; secret values are never stored)")
@register("http.methods.trace", "Send one TRACE request")
@register("http.cors", "Send one request with an untrusted Origin")
@register("web.content.default_page", "Inspect the root page for a default server page")
@register("web.content.admin_interface", "Inspect the root and admin paths for administrative product markers")
@register("web.content.portal", "Request the portal path and check product markers")
def v_exposure(t: Target) -> Result:
    if (r := _need(t, "host", "ip", "port")):
        return r
    obs, _ = exposure.audit_exposure(t.scheme or "https", t.host, t.ip, t.port, exposure.Throttle(t.http_rps), lambda: False)  # type: ignore[arg-type]
    return from_observations(t, obs)


# ------------------------------------------------------------------ API
@register("api.path", "Request the published API document again")
@register("api.routes.auth", "Call the documented-secured operation without credentials")
@register("api.graphql_introspection", "Send one introspection query")
@register("api.rate_limit_headers", "Probe API operations for rate-limit signalling")
@register("api.versions", "Probe versioned paths")
@register("api.inventory", "Compare client-referenced paths with the specification")
@register("api.sensitive_data", "Call open operations and count personal-data patterns (no data stored)")
def v_api(t: Target) -> Result:
    if (r := _need(t, "host", "ip", "port")):
        return r
    obs, _ = api_discovery.discover_and_assess(t.scheme or "https", t.host, t.ip, t.port, exposure.Throttle(t.http_rps),  # type: ignore[arg-type]
                                               lambda: False, t.scope.allows_host)
    res = from_observations(t, obs)
    if res.outcome != "inconclusive":
        return res
    # The API was not rediscovered (e.g. its specification was removed), so the discovery-based check
    # produced nothing. Fall back to a direct, targeted request where the finding names one endpoint.
    scheme = t.scheme or "https"
    if t.rule_id == "api.graphql_introspection":
        r = checks.fetch(scheme, t.host, t.ip, t.port, t.path or "/graphql", method="POST",  # type: ignore[arg-type]
                         headers={"Content-Type": "application/json"},
                         content=b'{"query":"query { __schema { queryType { name } } }"}')
        if r is None:
            return res
        ev = {"url": r.url, "status": r.status, "introspection": b"__schema" in r.body[:65536]}
        if ev["introspection"]:
            return Result("present", "The introspection query still returns the schema.", ev)
        return Result("fixed", f"The introspection query is refused (HTTP {r.status}, no schema returned).", ev)
    if t.rule_id in ("api.spec_public", "api.wsdl_public", "api.postman_public", "api.auth_not_enforced"):
        r = checks.fetch(scheme, t.host, t.ip, t.port, t.path or "/")  # type: ignore[arg-type]
        if r is None:
            return res
        ev = {"url": r.url, "status": r.status}
        if r.status in (401, 403):
            return Result("fixed", f"The endpoint now requires authentication (HTTP {r.status}).", ev)
        if r.status in (404, 410):
            return Result("fixed", f"The endpoint is no longer served (HTTP {r.status}).", ev)
        if t.rule_id == "api.auth_not_enforced" and 200 <= r.status < 300:
            return Result("present", f"The operation still answers HTTP {r.status} without credentials.", ev)
        return Result("inconclusive", f"The endpoint answered HTTP {r.status}; this does not prove the issue is fixed.", ev)
    return Result("inconclusive", "The API is no longer discoverable on this host (specification and documented endpoints do not "
                                  "answer), which is consistent with removal or protection, but this host-wide check cannot run "
                                  "without an inventory. Confirm with a new scan.")


# ------------------------------------------------------------------ CVE (version) and Nuclei (template)
@register("cve.version", "Re-fingerprint the software version and re-evaluate the CVE's affected ranges (back-ports considered)")
def v_cve(t: Target) -> Result:
    from ..db import system_tx
    from ..intel import products, versions
    from ..intel.correlate import aliases_for
    from ..models.intel import CveProduct
    from sqlalchemy import select
    from ..scanning import vulns

    product_name = t.details.get("product")
    key = next((k for k, p in products.CATALOG.items() if p.display == product_name), None)
    if key is None:
        return Result("inconclusive", "The product cannot be re-identified automatically.")
    found: list[products.Identified] = []
    if t.asset_kind == "service" and t.ip and t.port:
        found = products.from_banner(vulns.grab_banner(t.ip, t.port))
    elif t.host and t.ip and t.port:
        r = checks.fetch(t.scheme or "https", t.host, t.ip, t.port)
        if r is None:
            return Result("inconclusive", INCONCLUSIVE_NO_RESULT)
        found = products.from_headers(r.header("server"), r.header("x-powered-by"))
    ident = next((i for i in products.merge(found) if i.key == key), None)
    if ident is None or not ident.version:
        if not t.details.get("version"):
            why = (f"{product_name} does not expose its version, so whether {t.cve_id} is fixed cannot be determined from the outside. "
                   "Verify the installed version on the device, or enable active verification for template-based confirmation.")
        elif ident is None:
            why = f"{product_name} was not identified on this endpoint any more; confirm with a new scan whether it was removed."
        else:
            why = (f"{product_name} no longer exposes a version; hiding the version string is not remediation. "
                   "Verify the installed version on the host.")
        return Result("inconclusive", why, {"product": product_name, "version_observed": None})
    cpes = {a for vp in products.CATALOG[key].cpes for a in aliases_for(*vp)}
    with system_tx() as db:
        rows = db.scalars(select(CveProduct).where(CveProduct.cve_id == t.cve_id)).all()
    rows = [r for r in rows if (r.vendor, r.product) in cpes]
    hit = next((r for r in rows if versions.in_range(ident.version, exact=r.version, start_incl=r.version_start_including,
                                                     start_excl=r.version_start_excluding, end_incl=r.version_end_including,
                                                     end_excl=r.version_end_excluding)), None)
    ev = {"product": product_name, "version_before": t.details.get("version"), "version_observed": ident.version,
          "fingerprint": ident.raw, "cve": t.cve_id, "backport_hint": ident.backport_hint}
    if hit is not None:
        note = " (distribution build: a back-ported fix is possible; verify with the distro tracker)" if ident.backport_hint else ""
        return Result("present", f"Version {ident.version} is still inside an affected range{note}.", ev)
    return Result("fixed", f"Version {ident.version} is outside every affected range published for {t.cve_id}.", ev)


@register("nuclei.template", "Re-run the same Nuclei template against the same target (active, non-destructive)", active=True)
def v_nuclei(t: Target) -> Result:
    from ..scanning import tools

    if not t.active_testing:
        return Result("inconclusive", "Active verification is disabled for this organization; enable it to revalidate template-based findings.")
    template = t.details.get("template") or (t.rule_id.split(".", 1)[1] if t.rule_id.startswith("nuclei.") else None)
    url = t.asset_value if (t.asset_value or "").startswith("http") else None
    if not template or not url:
        return Result("inconclusive", "The template or target URL is unknown.")
    # Same guard as every other network validator: only a host that is still in verified scope and
    # resolves to a permitted public address is contacted.
    if (r := _need(t, "host", "ip", "port")):
        return r
    # An unreachable target proves nothing: confirm it answers (pinned to the validated address)
    # before treating "no template match" as fixed.
    probe = checks.fetch(t.scheme or "https", t.host, t.ip, t.port, "/", timeout=8)
    if probe is None:
        return Result("inconclusive", "The target did not respond, so a missing template match cannot show that the issue is fixed.",
                      {"template": template, "target": url, "ip": t.ip})
    try:
        rows = tools.nuclei_template(url, template, lambda: False, rate=t.http_rps)
    except tools.EngineUnavailable as exc:  # includes EngineFailed and EngineTimedOut
        return Result("inconclusive", f"Nuclei did not complete: {exc}")
    ev = {"template": template, "target": url, "ip": t.ip, "matches": len(rows)}
    if rows:
        return Result("present", "The template still matches.", ev)
    return Result("fixed", "The target responded and the template ran to completion without matching.", ev)


@register("brand.lookalike", "Resolve the look-alike domain and re-check its web page (NXDOMAIN = taken down)")
def v_brand(t: Target) -> Result:
    from ..threat.brand import DnsUnavailable, registered

    domain = t.details.get("domain") or t.location
    try:
        rec = registered(domain)
    except DnsUnavailable:
        return Result("inconclusive", f"DNS lookups for {domain} failed (SERVFAIL/timeout); the finding is not resolved.")
    if rec is None:
        return Result("fixed", f"{domain} no longer exists in DNS (NXDOMAIN): taken down or expired.", {"domain": domain, "dns": "NXDOMAIN"})
    return Result("present", f"{domain} is still registered and resolves.", {"domain": domain, "dns": rec})


@register("ransomware.listing", "Leak-site claims cannot be validated technically; the analyst records the investigation outcome")
def v_claim(t: Target) -> Result:
    return Result("inconclusive", "A leak-site claim cannot be confirmed or disproved by a technical check. Record the incident-response "
                                  "outcome as false positive or accepted risk.")


def validator_key_for(rule_id: str, *, cve_id: str | None, source_engine: str | None) -> str | None:
    from ..scanning.rules import RULES

    if rule_id in RULES:
        return RULES[rule_id].validator
    if cve_id and source_engine != "nuclei":
        return "cve.version"
    if source_engine == "nuclei" or rule_id.startswith("nuclei."):
        return "nuclei.template"
    if rule_id == "brand.lookalike_domain":
        return "brand.lookalike"
    if rule_id == "ransomware.leak_site_claim":
        return "ransomware.listing"
    return None


def parse_location(location: str, asset_kind: str | None, asset_value: str | None) -> tuple[str | None, str | None, int | None, str]:
    """(scheme, host, port, path) from a finding location / asset."""
    loc = location.split("#", 1)[0]
    for candidate in (loc, asset_value or ""):
        if candidate.startswith(("http://", "https://")):
            u = urlparse(candidate)
            port = u.port or (443 if u.scheme == "https" else 80)
            return u.scheme, u.hostname, port, u.path or "/"
    for candidate in (loc, asset_value or ""):
        base = candidate.split("/", 1)[0]
        if base.count(":") == 1:
            h, _, p = base.partition(":")
            if p.isdigit():
                return ("https" if p in ("443", "8443") else None), h, int(p), "/"
    host = (asset_value or loc).split("/")[0]
    return None, host or None, None, "/"


def resolve_ip(host: str | None, scope: Scope) -> str | None:
    """Return an address the validator may contact: the host must be in verified scope (or be an
    in-scope IP) and resolve to a permitted address."""
    import ipaddress

    if not host:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return str(ip) if scope.allows_ip(str(ip)) else None
    if not scope.allows_host(host):
        return None
    ips = public_ips(host, scope)
    return ips[0] if ips else None
