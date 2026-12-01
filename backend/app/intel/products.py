"""Software identification: fingerprints → (vendor, product) as used in NVD CPE names.

Sources: httpx technology detections ("Name:version"), HTTP Server / X-Powered-By headers, service
banners (SSH/FTP/SMTP/POP3/IMAP), Nmap service/version detection (CPE names) and product-identifying
portals (no version). Products outside the catalogue are kept under their CPE vendor/product, so
NVD correlation also covers services such as databases and mail servers that Nmap identifies.

``backport_hint`` is set when the banner shows a distribution package build (Debian, Ubuntu, RHEL…):
such builds often carry security fixes without changing the upstream version number, so a version
match is reported as *needs verification* rather than *potentially affected*.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Product:
    key: str
    display: str
    cpes: tuple[tuple[str, str], ...]   # (vendor, product) aliases used by NVD


CATALOG: dict[str, Product] = {p.key: p for p in [
    Product("nginx", "nginx", (("f5", "nginx"), ("nginx", "nginx"), ("igor_sysoev", "nginx"))),
    Product("apache_httpd", "Apache HTTP Server", (("apache", "http_server"),)),
    Product("openssh", "OpenSSH", (("openbsd", "openssh"),)),
    Product("openssl", "OpenSSL", (("openssl", "openssl"),)),
    Product("php", "PHP", (("php", "php"),)),
    Product("iis", "Microsoft IIS", (("microsoft", "internet_information_services"), ("microsoft", "iis"))),
    Product("tomcat", "Apache Tomcat", (("apache", "tomcat"),)),
    Product("jetty", "Eclipse Jetty", (("eclipse", "jetty"),)),
    Product("litespeed", "LiteSpeed Web Server", (("litespeedtech", "litespeed_web_server"),)),
    Product("caddy", "Caddy", (("caddyserver", "caddy"),)),
    Product("haproxy", "HAProxy", (("haproxy", "haproxy"),)),
    Product("varnish", "Varnish Cache", (("varnish-cache", "varnish_cache"), ("varnish_cache_project", "varnish_cache"))),
    Product("traefik", "Traefik", (("traefik", "traefik"),)),
    Product("envoy", "Envoy", (("envoyproxy", "envoy"),)),
    Product("exim", "Exim", (("exim", "exim"),)),
    Product("postfix", "Postfix", (("postfix", "postfix"),)),
    Product("vsftpd", "vsftpd", (("beasts", "vsftpd"), ("vsftpd_project", "vsftpd"))),
    Product("proftpd", "ProFTPD", (("proftpd", "proftpd"),)),
    Product("pureftpd", "Pure-FTPd", (("pureftpd", "pure-ftpd"),)),
    Product("dovecot", "Dovecot", (("dovecot", "dovecot"),)),
    Product("jenkins", "Jenkins", (("jenkins", "jenkins"),)),
    Product("grafana", "Grafana", (("grafana", "grafana"),)),
    Product("gitlab", "GitLab", (("gitlab", "gitlab"),)),
    Product("wordpress", "WordPress", (("wordpress", "wordpress"),)),
    Product("drupal", "Drupal", (("drupal", "drupal"),)),
    Product("joomla", "Joomla!", (("joomla", "joomla\\!"), ("joomla", "joomla"))),
    Product("express", "Express", (("expressjs", "express"), ("openjsf", "express"))),
    Product("fortios", "Fortinet FortiOS", (("fortinet", "fortios"),)),
    Product("cisco_asa", "Cisco ASA", (("cisco", "adaptive_security_appliance_software"),)),
    Product("panos", "Palo Alto PAN-OS", (("paloaltonetworks", "pan-os"),)),
    Product("ivanti_ics", "Ivanti Connect Secure", (("ivanti", "connect_secure"), ("pulsesecure", "pulse_connect_secure"))),
    Product("citrix_adc", "Citrix NetScaler ADC / Gateway", (("citrix", "netscaler_application_delivery_controller"), ("citrix", "netscaler_gateway"))),
    Product("exchange", "Microsoft Exchange Server", (("microsoft", "exchange_server"),)),
]}

# httpx technology names → catalogue key
TECH_NAMES = {
    "nginx": "nginx", "apache http server": "apache_httpd", "apache": "apache_httpd", "openssh": "openssh",
    "openssl": "openssl", "php": "php", "iis": "iis", "microsoft iis": "iis", "apache tomcat": "tomcat", "tomcat": "tomcat",
    "jetty": "jetty", "litespeed": "litespeed", "caddy": "caddy", "haproxy": "haproxy", "varnish": "varnish",
    "traefik": "traefik", "envoy": "envoy", "jenkins": "jenkins", "grafana": "grafana", "gitlab": "gitlab",
    "wordpress": "wordpress", "drupal": "drupal", "joomla": "joomla", "express": "express",
}

# Server / X-Powered-By header tokens: Product/version
HEADER_TOKENS = [
    (re.compile(r"\bnginx/(\d[\w.]*)", re.I), "nginx"),
    (re.compile(r"\bApache/(\d[\w.]*)", re.I), "apache_httpd"),
    (re.compile(r"\bOpenSSL/(\d[\w.]*)", re.I), "openssl"),
    (re.compile(r"\bPHP/(\d[\w.]*)", re.I), "php"),
    (re.compile(r"\bMicrosoft-IIS/(\d[\w.]*)", re.I), "iis"),
    (re.compile(r"\bApache-Coyote/|\bApache Tomcat/(\d[\w.]*)", re.I), "tomcat"),
    (re.compile(r"\bJetty\((\d[\w.]*)", re.I), "jetty"),
    (re.compile(r"\bLiteSpeed(?:/(\d[\w.]*))?", re.I), "litespeed"),
    (re.compile(r"\bCaddy\b", re.I), "caddy"),
    (re.compile(r"\bExpress\b", re.I), "express"),
]
BANNER_TOKENS = [
    (re.compile(r"OpenSSH[_-](\d[\w.]*)", re.I), "openssh"),
    (re.compile(r"\bvsFTPd (\d[\w.]*)", re.I), "vsftpd"),
    (re.compile(r"ProFTPD (\d[\w.]*)", re.I), "proftpd"),
    (re.compile(r"Pure-FTPd", re.I), "pureftpd"),
    (re.compile(r"\bExim (\d[\w.]*)", re.I), "exim"),
    (re.compile(r"\bPostfix\b", re.I), "postfix"),
    (re.compile(r"\bDovecot\b", re.I), "dovecot"),
    (re.compile(r"Microsoft ESMTP MAIL Service, Version: (\d[\w.]*)", re.I), "exchange"),
]
PORTAL_PRODUCTS = {
    "Fortinet FortiGate SSL VPN": "fortios", "Cisco ASA / AnyConnect": "cisco_asa", "Palo Alto GlobalProtect": "panos",
    "Ivanti Connect Secure (Pulse)": "ivanti_ics", "Citrix Gateway / NetScaler": "citrix_adc", "Outlook Web Access": "exchange",
    "Jenkins": "jenkins", "Grafana": "grafana",
}
_BACKPORT = re.compile(r"(ubuntu|debian|deb\d+u\d+|\+deb|centos|red ?hat|rhel|\.el\d|amzn|suse|sles|fedora|alpine|raspbian)", re.I)


@dataclass
class Identified:
    key: str
    version: str | None
    source: str
    raw: str
    backport_hint: bool = False
    display: str | None = None          # for products outside the catalogue ("cpe:<vendor>:<product>" keys)
    product: Product = field(init=False)

    def __post_init__(self) -> None:
        if self.key in CATALOG:
            self.product = CATALOG[self.key]
        else:
            _, vendor, product = self.key.split(":", 2)
            self.product = Product(self.key, (self.display or product.replace("_", " "))[:160], ((vendor, product),))
        if self.version:
            self.version = self.version.strip(".")[:80] or None


def _clean_version(v: str | None) -> str | None:
    if not v:
        return None
    m = re.match(r"\d+(?:\.\d+)*(?:p\d+|[a-z](?![a-z]))?", v, re.I)
    return m.group(0) if m else None


def from_httpx_tech(tech: list[str] | None) -> list[Identified]:
    out = []
    for t in tech or []:
        name, _, ver = t.partition(":")
        key = TECH_NAMES.get(name.strip().lower())
        if key:
            out.append(Identified(key, _clean_version(ver), "httpx", t[:400]))
    return out


def from_headers(server: str | None, powered_by: str | None) -> list[Identified]:
    out = []
    for header, value in (("server", server), ("x-powered-by", powered_by)):
        if not value:
            continue
        backport = bool(_BACKPORT.search(value))
        for rx, key in HEADER_TOKENS:
            m = rx.search(value)
            if m:
                ver = m.group(1) if m.groups() else None
                out.append(Identified(key, _clean_version(ver), f"header:{header}", f"{header}: {value}"[:400], backport))
    return out


def from_banner(banner: str | None) -> list[Identified]:
    if not banner:
        return []
    backport = bool(_BACKPORT.search(banner))
    out = []
    for rx, key in BANNER_TOKENS:
        m = rx.search(banner)
        if m:
            ver = m.group(1) if m.groups() else None
            out.append(Identified(key, _clean_version(ver), "banner", banner[:400], backport))
    return out


_VERSION_RANGE = re.compile(r"\bor (later|earlier|newer|older)\b|\d\s+-\s+\d|\.x\b", re.I)
_CPE_PART = re.compile(r"^[a-z0-9][a-z0-9_.\-!~]{0,99}$")


def _parse_cpe(cpe: str) -> tuple[str, str, str | None] | None:
    """cpe:/a:vendor:product[:version] (CPE 2.2, as Nmap reports it) -> (vendor, product, version)."""
    parts = cpe.strip().lower().split(":")
    if len(parts) < 4 or parts[0] != "cpe" or parts[1] != "/a":
        return None
    vendor, product = parts[2], parts[3]
    if not (_CPE_PART.match(vendor) and _CPE_PART.match(product)):
        return None
    return vendor, product, (parts[4] if len(parts) > 4 and parts[4] else None)


def _catalog_key(vendor: str, product: str) -> str | None:
    for p in CATALOG.values():
        if (vendor, product) in p.cpes:
            return p.key
    return None


def from_nmap(info: dict | None) -> list[Identified]:
    """Nmap service detection for one port. Only probe-based matches are used (method "probed"):
    a "table" match is merely the port's conventional service name."""
    if not info or info.get("method") != "probed" or not info.get("product"):
        return []
    product_name, version = info.get("product") or "", info.get("version")
    if version and _VERSION_RANGE.search(version):
        version = None   # "9.6.0 or later", "2.2.0 - 2.4.x": a range is not an exact version (would match wrong CVEs)
    raw = " ".join(x for x in (product_name, version, f"({info['extrainfo']})" if info.get("extrainfo") else None) if x)
    backport = bool(_BACKPORT.search(f"{version or ''} {info.get('extrainfo') or ''}"))
    out = []
    for cpe in info.get("cpe") or []:
        parsed = _parse_cpe(cpe)
        if not parsed:
            continue
        vendor, product, cpe_version = parsed
        key = _catalog_key(vendor, product) or f"cpe:{vendor}:{product}"
        out.append(Identified(key, _clean_version(version and (cpe_version or version)), "nmap", f"nmap: {raw}"[:400], backport,
                              display=product_name))
    if not out:
        key = TECH_NAMES.get(product_name.strip().lower())
        if key:
            out.append(Identified(key, _clean_version(version), "nmap", f"nmap: {raw}"[:400], backport))
    return out


def from_portal(name: str | None) -> list[Identified]:
    key = PORTAL_PRODUCTS.get(name or "")
    return [Identified(key, None, "portal", name or "")] if key else []


def merge(items: list[Identified]) -> list[Identified]:
    """One record per product: prefer an entry with a version; keep backport hints."""
    best: dict[str, Identified] = {}
    for it in items:
        cur = best.get(it.key)
        if cur is None or (it.version and not cur.version):
            if cur is not None:
                it.backport_hint = it.backport_hint or cur.backport_hint
            best[it.key] = it
        elif cur is not None:
            cur.backport_hint = cur.backport_hint or it.backport_hint
    return list(best.values())
