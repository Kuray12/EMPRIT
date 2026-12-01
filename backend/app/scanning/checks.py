"""Built-in, non-destructive audit checks.

Each check returns Observations: ``fail`` (issue present, with evidence) or ``pass`` (the check ran
to completion and the issue is absent, with evidence). A check that cannot complete (timeout,
unreachable, client limitation) returns *nothing* for that rule — an inconclusive result must never
resolve a finding.

All network connections go to an IP address that has already been validated against the scan scope
and the public-address policy; the hostname is only used for Host/SNI.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID

USER_AGENT = "EMPRIT-ASM/0.2 (+authorized security assessment)"
BODY_LIMIT = 64 * 1024


@dataclass
class Observation:
    rule_id: str
    asset_kind: str          # asset the finding attaches to
    asset_value: str
    location: str            # stable location used for de-duplication
    outcome: str             # "fail" | "pass"
    evidence: dict[str, Any] = field(default_factory=dict)
    evidence_kind: str = "http"
    # Dynamic findings (CVE correlation, Nuclei templates, API indicators) carry their own content:
    # title, category, severity, confidence, risk_score and optional cve_id / vuln_status / priority /
    # priority_factors / details / source_engine.
    meta: dict[str, Any] | None = None


# ====================================================================== DNS / email
class DnsLookupError(Exception):
    pass


class DnsClient(Protocol):
    def query(self, name: str, rtype: str) -> list[str] | None:
        """Return answers as text; [] for NOERROR/no data; None for NXDOMAIN; raise DnsLookupError on failure."""


class SystemDns:
    def __init__(self, lifetime: float = 6.0) -> None:
        import dns.resolver

        self._resolver = dns.resolver.Resolver()
        self._resolver.lifetime = lifetime
        self._resolver.timeout = min(3.0, lifetime)

    def query(self, name: str, rtype: str) -> list[str] | None:
        import dns.exception
        import dns.resolver

        try:
            answer = self._resolver.resolve(name, rtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return None
        except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.resolver.YXDOMAIN) as exc:
            raise DnsLookupError(str(exc)) from exc
        out = []
        for r in answer:
            if rtype == "TXT":
                out.append(b"".join(r.strings).decode("utf-8", "replace"))
            else:
                out.append(r.to_text().rstrip("."))
        return out


_ALL_RE = re.compile(r"(?:^|\s)([+?~-]?)all(?:\s|$)", re.IGNORECASE)


def audit_domain(domain: str, dns_client: DnsClient) -> tuple[list[Observation], dict]:
    """Email-authentication and DNS hygiene for a registrable domain."""
    obs: list[Observation] = []
    attrs: dict[str, Any] = {}

    def ob(rule: str, outcome: str, ev: dict) -> None:
        obs.append(Observation(rule, "domain", domain, domain, outcome, {"domain": domain, **ev}, "dns"))

    try:
        txt = dns_client.query(domain, "TXT") or []
        spf = [t for t in txt if t.lower().startswith("v=spf1")]
        attrs["spf"] = spf
        ob("dns.spf_missing", "pass" if spf else "fail", {"query": f"TXT {domain}", "spf_records": spf})
        ob("dns.spf_multiple", "fail" if len(spf) > 1 else "pass", {"spf_records": spf})
        if len(spf) == 1:
            m = _ALL_RE.search(spf[0])
            qualifier = (m.group(1) or "+") if m else None
            permissive = qualifier in ("+", "?")
            ob("dns.spf_permissive", "fail" if permissive else "pass", {"spf_record": spf[0], "all_qualifier": qualifier})
    except DnsLookupError:
        pass

    try:
        dmarc_txt = dns_client.query(f"_dmarc.{domain}", "TXT") or []
        dmarc = [t for t in dmarc_txt if t.lower().startswith("v=dmarc1")]
        attrs["dmarc"] = dmarc[0] if dmarc else None
        ob("dns.dmarc_missing", "pass" if dmarc else "fail", {"query": f"TXT _dmarc.{domain}", "dmarc_records": dmarc})
        if dmarc:
            policy = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", dmarc[0], re.IGNORECASE)
            p = policy.group(1).lower() if policy else None
            ob("dns.dmarc_none", "fail" if p in (None, "none") else "pass", {"dmarc_record": dmarc[0], "policy": p})
    except DnsLookupError:
        pass

    try:
        caa = dns_client.query(domain, "CAA") or []
        attrs["caa"] = caa
        ob("dns.caa_missing", "pass" if caa else "fail", {"query": f"CAA {domain}", "caa_records": caa})
    except DnsLookupError:
        pass

    try:
        ds = dns_client.query(domain, "DS") or []
        attrs["dnssec"] = bool(ds)
        ob("dns.dnssec_disabled", "pass" if ds else "fail", {"query": f"DS {domain}", "ds_records": ds})
    except DnsLookupError:
        pass

    for rtype, key in (("MX", "mx"), ("NS", "ns")):
        try:
            attrs[key] = dns_client.query(domain, rtype) or []
        except DnsLookupError:
            pass
    return obs, attrs


def audit_cname(host: str, dns_client: DnsClient, asset_kind: str = "subdomain") -> tuple[list[Observation], str | None]:
    try:
        cname = dns_client.query(host, "CNAME")
    except DnsLookupError:
        return [], None
    if not cname:
        return [], None
    target = cname[0]
    try:
        a = dns_client.query(target, "A")
        aaaa = dns_client.query(target, "AAAA")
    except DnsLookupError:
        return [], target
    dangling = a is None and aaaa is None  # NXDOMAIN for the CNAME target
    ev = {"host": host, "cname": target, "target_resolves": not dangling}
    return [Observation("dns.dangling_cname", asset_kind, host, host, "fail" if dangling else "pass", ev, "dns")], target


# ====================================================================== HTTP
_SAFE_PATH = re.compile(r"/[^\s@\\#]*")


class UnsafePath(ValueError):
    pass


def _ip_url(scheme: str, ip: str, port: int, path: str) -> str:
    """URL pinned to ``ip``. Only an absolute path (and query) may follow the authority: a
    target-supplied path such as ``@internal:8000/x`` must never be able to change where we connect."""
    if not isinstance(path, str) or not _SAFE_PATH.fullmatch(path) or path.startswith("//"):
        raise UnsafePath("unsafe request path")
    host = f"[{ip}]" if ipaddress.ip_address(ip).version == 6 else ip
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    url = f"{scheme}://{host}{'' if default else f':{port}'}{path}"
    u = httpx.URL(url)
    if u.userinfo or u.host != ip.strip("[]") or (u.port or (443 if scheme == "https" else 80)) != port:
        raise UnsafePath("request authority does not match the pinned address")
    return url


def origin(scheme: str, host: str, port: int) -> str:
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    return f"{scheme}://{host}{'' if default else f':{port}'}"


@dataclass
class HttpResult:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    redirects: list[dict]

    def header(self, name: str) -> str | None:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return None

    def all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]


def fetch(scheme: str, host: str, ip: str, port: int, path: str = "/", *, timeout: float = 10.0,
          method: str = "GET", headers: dict[str, str] | None = None, content: bytes | None = None,
          total: float | None = None) -> HttpResult | None:
    """Request pinned to ``ip`` with Host/SNI = host. Does not follow redirects (callers inspect them).
    ``timeout`` bounds each network operation; ``total`` (default 3 × timeout) bounds the whole request,
    so a server that drips its response cannot hold the caller indefinitely."""
    import time as _time

    deadline = _time.monotonic() + (total if total is not None else timeout * 3)
    try:
        # The scanner must read sites whose TLS is broken; certificate validity is audited separately (audit_tls).
        with httpx.Client(verify=False, timeout=timeout, follow_redirects=False, trust_env=False) as client:  # nosec B501
            ext = {"sni_hostname": host} if scheme == "https" else {}
            hdrs = {"Host": host if port in (80, 443) else f"{host}:{port}", "User-Agent": USER_AGENT, "Accept": "*/*", **(headers or {})}
            with client.stream(method, _ip_url(scheme, ip, port, path), headers=hdrs, extensions=ext, content=content) as r:
                body = b""
                for chunk in r.iter_bytes():
                    body += chunk
                    if len(body) >= BODY_LIMIT:
                        break
                    if _time.monotonic() > deadline:
                        return None
                return HttpResult(origin(scheme, host, port) + path, r.status_code, list(r.headers.multi_items()), body[:BODY_LIMIT], [])
    except (httpx.HTTPError, OSError, ssl.SSLError, UnsafePath):
        return None


def html_title(body: bytes) -> bytes | None:
    """Text of the first <title> element, found in linear time (no cross-tag backtracking regex)."""
    m = re.search(rb"<title[^<>]*>", body, re.IGNORECASE)
    if not m:
        return None
    end = body.lower().find(b"</title>", m.end())
    return body[m.end():end] if end >= 0 else None


_VERSION_RE = re.compile(r"\d+\.\d+")
_TAG = re.compile(rb"<(script|link)\b([^>]*)>", re.I)
_ATTR = re.compile(rb"""([a-zA-Z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")


def cross_origin_resources(html: bytes, page_host: str) -> list[dict]:
    """Cross-origin <script src> and <link rel=stylesheet href> with their integrity attributes."""
    from urllib.parse import urlparse

    out = []
    for m in _TAG.finditer(html[:BODY_LIMIT]):
        tag = m.group(1).lower().decode()
        attrs = {a.group(1).lower().decode(): (a.group(2) or a.group(3) or a.group(4) or b"").decode("utf-8", "replace")
                 for a in _ATTR.finditer(m.group(2))}
        if tag == "script":
            url = attrs.get("src")
        elif "stylesheet" in attrs.get("rel", "").lower():
            url = attrs.get("href")
        else:
            continue
        if not url or not url.startswith(("https://", "http://", "//")):
            continue
        host = (urlparse(url if not url.startswith("//") else "https:" + url).hostname or "").lower()
        if host and host != page_host.lower():
            out.append({"type": tag, "url": url[:500], "integrity": attrs.get("integrity") or None,
                        "crossorigin": attrs.get("crossorigin")})
    return out[:50]


def _cookie(header_value: str) -> tuple[str, set[str]]:
    parts = [p.strip() for p in header_value.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    flags = {p.split("=", 1)[0].strip().lower() for p in parts[1:] if p}
    return name, flags


def _header_evidence(r: HttpResult, names: list[str]) -> dict:
    return {"url": r.url, "status": r.status, "headers": {n: r.header(n) for n in names}}


def audit_https(host: str, ip: str, port: int = 443) -> tuple[list[Observation], dict]:
    r = fetch("https", host, ip, port)
    if r is None:
        return [], {}
    loc = origin("https", host, port)
    obs: list[Observation] = []

    def ob(rule: str, failed: bool, ev: dict, location: str = loc) -> None:
        obs.append(Observation(rule, "web", loc, location, "fail" if failed else "pass", ev))

    ctype = (r.header("content-type") or "").lower()
    is_html = "text/html" in ctype
    hsts = r.header("strict-transport-security")
    ob("http.hsts_missing", hsts is None, _header_evidence(r, ["strict-transport-security"]))
    if hsts is not None:
        m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.IGNORECASE)
        age = int(m.group(1)) if m else 0
        ob("http.hsts_weak", age < 15552000, {**_header_evidence(r, ["strict-transport-security"]), "max_age": age})
    if 200 <= r.status < 400:
        ob("http.xcto_missing", (r.header("x-content-type-options") or "").strip().lower() != "nosniff",
           _header_evidence(r, ["x-content-type-options", "content-type"]))
    if is_html and 200 <= r.status < 300:
        csp = r.header("content-security-policy")
        ob("http.csp_missing", csp is None, _header_evidence(r, ["content-security-policy", "content-security-policy-report-only"]))
        framing = r.header("x-frame-options") or ("frame-ancestors" in (csp or "").lower() and "csp")
        ob("http.clickjacking", not framing, _header_evidence(r, ["x-frame-options", "content-security-policy"]))
        resources = cross_origin_resources(r.body, host)
        missing = [x for x in resources if not x["integrity"]]
        ob("http.sri_missing", bool(missing), {"url": r.url, "cross_origin_resources": len(resources),
                                               "without_integrity": missing[:20]})
        listing = b"<title>index of /" in r.body[:4096].lower()
        ob("http.directory_listing", listing, {"url": r.url, "status": r.status,
                                               "body_excerpt": r.body[:600].decode("utf-8", "replace") if listing else None})
    head = r.body[:2048]
    if b"<ListBucketResult" in head or b"<EnumerationResults" in head:
        ob("cloud.public_bucket_listing", True, {"url": r.url, "status": r.status,
                                                 "listing_format": "S3/GCS" if b"<ListBucketResult" in head else "Azure Blob",
                                                 "body_excerpt": r.body[:400].decode("utf-8", "replace")})
    elif 200 <= r.status < 500:
        ob("cloud.public_bucket_listing", False, {"url": r.url, "status": r.status})
    disclosed = {n: r.header(n) for n in ("server", "x-powered-by", "x-aspnet-version") if r.header(n) and _VERSION_RE.search(r.header(n) or "")}
    ob("http.server_disclosure", bool(disclosed), {"url": r.url, "headers": disclosed or {n: r.header(n) for n in ("server", "x-powered-by")}})

    # cookies: names and attributes only — values are never stored
    for raw in r.all("set-cookie"):
        name, flags = _cookie(raw)
        if not name:
            continue
        ev = {"url": r.url, "cookie": name, "attributes": sorted(flags)}
        cl = f"{loc}#cookie={name}"
        ob("http.cookie_no_secure", "secure" not in flags, ev, cl)
        ob("http.cookie_no_httponly", "httponly" not in flags, ev, cl)
        ob("http.cookie_no_samesite", "samesite" not in flags, ev, cl)

    title = html_title(r.body[:BODY_LIMIT])
    attrs = {"url": loc, "status": r.status, "server": r.header("server"), "x_powered_by": r.header("x-powered-by"),
             "content_type": ctype or None,
             "title": title.decode("utf-8", "replace").replace("\x00", "").strip()[:200] if title is not None else None}
    return obs, attrs


def audit_http_redirect(host: str, ip: str, port: int = 80) -> list[Observation]:
    r = fetch("http", host, ip, port)
    if r is None:
        return []
    loc = origin("http", host, port)
    location = r.header("location") or ""
    redirects_https = r.status in (301, 302, 303, 307, 308) and location.lower().startswith(f"https://{host.lower()}")
    serves_content = 200 <= r.status < 300
    if not (redirects_https or serves_content):
        return []  # e.g. 403/404/redirect elsewhere: inconclusive for this rule
    ev = {"url": r.url, "status": r.status, "location": location or None}
    return [Observation("http.no_https_redirect", "web", loc, loc, "fail" if serves_content else "pass", ev)]


# ====================================================================== TLS
def _connect(ip: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((ip, port), timeout=timeout)


def _cert_info(der: bytes) -> dict:
    cert = x509.load_der_x509_certificate(der)

    def cn(name: x509.Name) -> str | None:
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return attrs[0].value if attrs else None  # type: ignore[return-value]

    try:
        sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    return {
        "subject_cn": cn(cert.subject), "issuer_cn": cn(cert.issuer), "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before_utc.isoformat(), "not_after": cert.not_valid_after_utc.isoformat(),
        "san": sans[:50], "serial": format(cert.serial_number, "x"),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(), "self_signed": cert.issuer == cert.subject,
    }


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def hostname_matches(host: str, sans: list[str], cn: str | None) -> bool:
    """RFC 6125 matching: SAN dNSNames (CN only when no SAN exists), single left-most wildcard label."""
    host = host.lower().rstrip(".")
    names = [n.lower().rstrip(".") for n in (sans or ([cn] if cn else []))]
    for n in names:
        if n == host:
            return True
        if n.startswith("*.") and "." in host:
            if host.split(".", 1)[1] == n[2:]:
                return True
    return False


def _legacy_handshake(host: str, ip: str, port: int, version: ssl.TLSVersion, timeout: float) -> bool | None:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None  # this client cannot test the protocol: inconclusive
    try:
        with _connect(ip, port, timeout) as sock, ctx.wrap_socket(sock, server_hostname=host):
            return True
    except ssl.SSLError:
        return False
    except OSError:
        return None


def audit_tls(host: str, ip: str, port: int = 443, *, timeout: float = 8.0, now: datetime | None = None) -> tuple[list[Observation], dict]:
    loc = f"{host}:{port}"
    obs: list[Observation] = []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with _connect(ip, port, timeout) as sock, ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            negotiated, cipher = tls.version(), (tls.cipher() or [None])[0]
    except (OSError, ssl.SSLError):
        return [], {}
    if not der:
        return [], {}
    info = _cert_info(der)
    info.update({"protocol": negotiated, "cipher": cipher, "endpoint": loc})

    def ob(rule: str, failed: bool, extra: dict | None = None) -> None:
        obs.append(Observation(rule, "web", f"https://{host}" + ("" if port == 443 else f":{port}"), loc,
                               "fail" if failed else "pass", {**info, **(extra or {})}, "tls"))

    now = now or datetime.now(timezone.utc)
    days_left = (datetime.fromisoformat(info["not_after"]) - now).days
    ob("tls.cert_expired", days_left < 0, {"days_left": days_left})
    if days_left >= 0:
        ob("tls.cert_expiring", days_left <= 30, {"days_left": days_left})

    # Hostname match is evaluated independently of chain validation: OpenSSL stops at the first
    # chain error, so a self-signed certificate would otherwise hide a hostname mismatch.
    matched = hostname_matches(host, info.get("san") or [], info.get("subject_cn"))
    if not _is_ip(host):
        ob("tls.cert_hostname_mismatch", not matched, {"hostname": host, "matched": matched})

    verify_ctx = ssl.create_default_context()
    verify_error: str | None = None
    try:
        with _connect(ip, port, timeout) as sock, verify_ctx.wrap_socket(sock, server_hostname=host):
            pass
    except ssl.SSLCertVerificationError as exc:
        verify_error = exc.verify_message or str(exc)
    except (OSError, ssl.SSLError):
        verify_error = "inconclusive"
    if verify_error != "inconclusive":
        msg = (verify_error or "").lower()
        hostname_only = "hostname mismatch" in msg or "doesn't match" in msg or "ip address mismatch" in msg
        if "expired" not in msg and not hostname_only:
            ob("tls.cert_untrusted", bool(verify_error), {"verify_error": verify_error})
        elif hostname_only:
            ob("tls.cert_untrusted", False, {"verify_error": verify_error, "note": "chain valid; hostname reported separately"})

    results = {}
    for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        results[name] = _legacy_handshake(host, ip, port, ver, timeout)
    if any(v is True for v in results.values()):
        ob("tls.legacy_protocol", True, {"legacy_accepted": [k for k, v in results.items() if v]})
    elif all(v is False for v in results.values()):
        ob("tls.legacy_protocol", False, {"legacy_accepted": []})
    info["legacy_protocols"] = {k: v for k, v in results.items()}
    return obs, info


# ====================================================================== ports
DATABASE_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "Microsoft SQL Server", 1521: "Oracle", 27017: "MongoDB",
                  6379: "Redis", 9200: "Elasticsearch", 9300: "Elasticsearch transport", 5984: "CouchDB",
                  11211: "Memcached", 9042: "Cassandra", 2379: "etcd"}
REMOTE_ACCESS_PORTS = {3389: "RDP", 5900: "VNC", 23: "Telnet"}
WELL_KNOWN = {21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
              465: "SMTPS", 587: "SMTP submission", 993: "IMAPS", 995: "POP3S", 8080: "HTTP-alt", 8443: "HTTPS-alt",
              **DATABASE_PORTS, **REMOTE_ACCESS_PORTS}

QUICK_PORTS = sorted({21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 1433, 1521, 2379, 3306, 3389,
                      5432, 5900, 5984, 6379, 8000, 8080, 8443, 8888, 9042, 9200, 9300, 11211, 27017})
FULL_PORTS = sorted(set(QUICK_PORTS) | {
    20, 69, 79, 81, 88, 111, 135, 137, 139, 161, 179, 389, 427, 500, 512, 513, 514, 515, 548, 554, 623, 636, 873,
    902, 989, 990, 1025, 1080, 1194, 1723, 1883, 2000, 2049, 2082, 2083, 2086, 2087, 2181, 2222, 2375, 2376, 3000,
    3128, 3268, 3690, 4000, 4443, 4848, 5000, 5060, 5061, 5601, 5672, 5985, 5986, 6000, 6443, 7001, 7002, 8008, 8081,
    8086, 8088, 8181, 8291, 8333, 8500, 8834, 8880, 8983, 9000, 9001, 9090, 9091, 9100, 9418, 9443, 10000, 10250,
    15672, 25565, 50000, 50070})


def classify_ports(ip: str, open_ports: set[int], scanned: list[int]) -> list[Observation]:
    obs = []
    for port in sorted(set(scanned) & (set(DATABASE_PORTS) | set(REMOTE_ACCESS_PORTS) | {22})):
        loc = f"{ip}:{port}/tcp"
        if port in DATABASE_PORTS:
            rule, service = "net.exposed_database", DATABASE_PORTS[port]
        elif port in REMOTE_ACCESS_PORTS:
            rule, service = "net.exposed_remote_access", REMOTE_ACCESS_PORTS[port]
        else:
            rule, service = "net.ssh_exposed", "SSH"
        is_open = port in open_ports
        obs.append(Observation(rule, "service" if is_open else "ip", loc if is_open else ip, loc,
                               "fail" if is_open else "pass",
                               {"ip": ip, "port": port, "protocol": "tcp", "service_guess": service, "state": "open" if is_open else "closed"},
                               "network"))
    return obs


def evidence_hash(data: dict) -> str:
    import json

    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()
