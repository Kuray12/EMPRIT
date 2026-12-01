"""Scan profiles. Default scanning is non-destructive: passive subdomain sources, Certificate
Transparency and RDAP lookups, DNS queries, TCP connect checks on a fixed port list, single
protocol-valid UDP requests, ordinary HTTP GET/OPTIONS/TRACE requests and TLS handshakes, and
(where enabled) Nmap service/version detection on ports already found open."""
from __future__ import annotations

from typing import Any

from .checks import FULL_PORTS, QUICK_PORTS

PORT_PRESETS = {"none": None, "quick": QUICK_PORTS, "full": FULL_PORTS}

PROFILES: dict[str, dict[str, Any]] = {
    "quick": {
        "name": "Quick Scan", "available": True, "phase": 2,
        "description": "Targets as listed (no subdomain enumeration), common risky ports, web and TLS checks.",
        "subdomains": False, "ports": QUICK_PORTS, "web": True, "tls": True, "dns": False,
        "exposure": False, "udp": False, "intel": False, "software": True, "services": False, "api": False, "nuclei": False,
    },
    "full": {
        "name": "Full Security Audit", "available": True, "phase": 2,
        "description": "Passive and Certificate Transparency discovery, RDAP, extended TCP ports with Nmap service/version detection, scoped UDP checks, web exposure, TLS, DNS and email security.",
        "subdomains": True, "ports": FULL_PORTS, "web": True, "tls": True, "dns": True,
        "exposure": True, "udp": True, "intel": True, "software": True, "services": True, "api": True, "nuclei": False,
    },
    "dns_tls": {
        "name": "DNS and TLS Audit", "available": True, "phase": 2,
        "description": "Email authentication, CAA, DNSSEC, dangling CNAMEs, registration expiry, CT certificates and TLS checks. No port scan.",
        "subdomains": False, "ports": None, "web": False, "tls": True, "dns": True,
        "exposure": False, "udp": False, "intel": True, "software": False, "services": False, "api": False, "nuclei": False,
    },
    "custom": {
        "name": "Custom Scan Profile", "available": True, "phase": 2,
        "description": "Choose the discovery and audit stages, and the port set, for this run or schedule.",
        "subdomains": False, "ports": QUICK_PORTS, "web": True, "tls": True, "dns": False,
        "exposure": False, "udp": False, "intel": False, "software": True, "services": False, "api": False, "nuclei": False,
    },
    "api": {
        "name": "API Security Audit", "available": True, "phase": 3,
        "description": "Discovers REST (OpenAPI/Swagger), GraphQL, SOAP and JavaScript-referenced APIs on web ports and assesses OWASP API Top 10 indicators without credentials.",
        "subdomains": False, "ports": [80, 443, 8080, 8443], "web": True, "tls": False, "dns": False,
        "exposure": False, "udp": False, "intel": False, "software": True, "services": False, "api": True, "nuclei": False,
    },
    "vulnerability": {
        "name": "Vulnerability Assessment", "available": True, "phase": 3, "active": True,
        "description": "Software fingerprinting and CVE correlation plus ACTIVE verification with curated non-destructive Nuclei templates. Requires active testing to be enabled for the organization.",
        "subdomains": False, "ports": QUICK_PORTS, "web": True, "tls": True, "dns": False,
        "exposure": False, "udp": False, "intel": False, "software": True, "services": True, "api": False, "nuclei": True,
    },
}

CUSTOM_KEYS = ("subdomains", "web", "tls", "dns", "exposure", "udp", "intel", "software", "services", "api", "nuclei")


def resolve(profile: str, options: dict | None) -> dict[str, Any]:
    """Effective settings for a run. Only the custom profile accepts overrides."""
    base = dict(PROFILES[profile])
    if profile == "custom" and options:
        for k in CUSTOM_KEYS:
            if k in options:
                base[k] = bool(options[k])
        ports = options.get("ports")
        if isinstance(ports, str):
            base["ports"] = PORT_PRESETS.get(ports, QUICK_PORTS)
        elif isinstance(ports, list):
            base["ports"] = sorted({int(p) for p in ports if 1 <= int(p) <= 65535})[:500] or None
    return base


def public() -> list[dict]:
    return [{"key": k, "name": v["name"], "description": v["description"], "available": v["available"], "phase": v["phase"],
             "active": bool(v.get("active")),
             **({"defaults": {**{c: v.get(c) for c in CUSTOM_KEYS}, "ports": "quick"}} if k == "custom" else {})}
            for k, v in PROFILES.items()]


def requires_active_testing(profile: str, options: dict | None) -> bool:
    eff = resolve(profile, options) if PROFILES.get(profile, {}).get("available") else {}
    return bool(eff.get("nuclei"))
