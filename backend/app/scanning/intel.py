"""Asset intelligence from public registries (spec 7.1, 7.7, 7.8, 7.13, 7.14).

* RDAP (successor of WHOIS) for domains and IP networks, via the rdap.org bootstrap redirector.
* Certificate Transparency via crt.sh: certificates issued for the domain and the names they cover.
* Provider attribution: cloud / CDN / SaaS hosting inferred from CNAME targets and IP network owners.

These are third-party public services; failures return None (inconclusive) and are logged by the
pipeline. Nothing is guessed.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import httpx

TIMEOUT = 15.0
MAX_BYTES = 8 * 1024 * 1024
UA = "EMPRIT-ASM/0.2 (+authorized security assessment)"


def _get_json(url: str) -> dict | list | None:
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True, headers={"User-Agent": UA, "Accept": "application/json, application/rdap+json"}) as c:
            with c.stream("GET", url) as r:
                if r.status_code != 200:
                    return None
                body = b""
                for chunk in r.iter_bytes():
                    body += chunk
                    if len(body) > MAX_BYTES:
                        return None
        return json.loads(body)
    except (httpx.HTTPError, ValueError):
        return None


# ------------------------------------------------------------------ RDAP
def _vcard_name(entity: dict) -> str | None:
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if isinstance(item, list) and item and item[0] in ("fn", "org"):
            return str(item[3])
    return None


def _events(obj: dict) -> dict[str, str]:
    return {e.get("eventAction"): e.get("eventDate") for e in obj.get("events", []) if e.get("eventAction")}


def parse_rdap_domain(data: dict) -> dict:
    ev = _events(data)
    registrar = next((_vcard_name(e) for e in data.get("entities", []) if "registrar" in (e.get("roles") or [])), None)
    return {
        "registrar": registrar, "created": ev.get("registration"), "expires": ev.get("expiration"),
        "updated": ev.get("last changed"), "status": data.get("status", [])[:10],
        "nameservers": sorted({(ns.get("ldhName") or "").lower().rstrip(".") for ns in data.get("nameservers", []) if ns.get("ldhName")})[:10],
    }


def rdap_domain(domain: str) -> dict | None:
    data = _get_json(f"https://rdap.org/domain/{domain}")
    return parse_rdap_domain(data) if isinstance(data, dict) else None


def parse_rdap_ip(data: dict) -> dict:
    org = None
    for e in data.get("entities", []):
        if set(e.get("roles") or []) & {"registrant", "administrative"}:
            org = _vcard_name(e) or org
    cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in data.get("cidr0_cidrs", []) if c.get("length") is not None]
    return {"network_name": data.get("name"), "handle": data.get("handle"), "country": data.get("country"),
            "organization": org, "range": f"{data.get('startAddress')} – {data.get('endAddress')}" if data.get("startAddress") else None,
            "cidr": cidrs[:4]}


def rdap_ip(ip: str) -> dict | None:
    data = _get_json(f"https://rdap.org/ip/{ip}")
    return parse_rdap_ip(data) if isinstance(data, dict) else None


# ------------------------------------------------------------------ Certificate Transparency
def parse_ct(rows: list[dict], domain: str, *, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    names: set[str] = set()
    certs = []
    for r in rows:
        for n in str(r.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.").rstrip(".")
            if n and re.fullmatch(r"[a-z0-9.-]+", n):
                names.add(n)
        certs.append(r)
    certs.sort(key=lambda r: r.get("not_before") or "", reverse=True)
    recent = []
    cutoff = (now - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%S")
    for r in certs[:200]:
        if (r.get("not_before") or "") < cutoff:
            continue
        recent.append({"id": r.get("id"), "issuer": r.get("issuer_name"), "not_before": r.get("not_before"),
                       "not_after": r.get("not_after"), "names": sorted({x.strip().lower() for x in str(r.get("name_value", "")).splitlines()})[:20]})
        if len(recent) >= 20:
            break
    in_domain = sorted(n for n in names if n == domain or n.endswith("." + domain))
    related = sorted({registrable(n) for n in names} - {registrable(domain)})
    return {"certificates_seen": len(certs), "recent": recent, "latest_id": certs[0].get("id") if certs else None,
            "names_in_domain": in_domain[:2000], "related_domains": related[:200]}


def ct_lookup(domain: str) -> dict | None:
    rows = _get_json(f"https://crt.sh/?q=%25.{domain}&output=json&exclude=expired&deduplicate=Y")
    return parse_ct(rows, domain) if isinstance(rows, list) else None


def registrable(host: str) -> str:
    """Approximate registrable domain (last two labels, or three for common second-level suffixes)."""
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "net", "org", "ac", "go", "gov", "or", "web", "edu", "sch", "mil", "my", "biz"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# ------------------------------------------------------------------ providers
CNAME_PROVIDERS: list[tuple[str, str, str]] = [
    (r"\.s3[.-]([a-z0-9-]+\.)?amazonaws\.com$", "Amazon S3", "cloud_storage"),
    (r"\.cloudfront\.net$", "Amazon CloudFront", "cdn"),
    (r"\.elb\.amazonaws\.com$", "AWS Elastic Load Balancing", "cloud"),
    (r"\.amazonaws\.com$", "Amazon Web Services", "cloud"),
    (r"\.blob\.core\.windows\.net$", "Azure Blob Storage", "cloud_storage"),
    (r"\.azurewebsites\.net$", "Azure App Service", "cloud"),
    (r"\.(cloudapp\.net|cloudapp\.azure\.com|trafficmanager\.net)$", "Microsoft Azure", "cloud"),
    (r"\.(azureedge\.net|azurefd\.net)$", "Azure CDN / Front Door", "cdn"),
    (r"(^|\.)storage\.googleapis\.com$", "Google Cloud Storage", "cloud_storage"),
    (r"\.(appspot\.com|run\.app|web\.app|firebaseapp\.com|googleusercontent\.com|ghs\.googlehosted\.com)$", "Google Cloud", "cloud"),
    (r"\.herokuapp\.com$|\.herokudns\.com$", "Heroku", "paas"),
    (r"\.netlify\.(app|com)$", "Netlify", "paas"),
    (r"\.vercel(-dns)?\.(app|com)$", "Vercel", "paas"),
    (r"\.github\.io$", "GitHub Pages", "paas"),
    (r"\.fastly\.net$|\.fastlylb\.net$", "Fastly", "cdn"),
    (r"\.(akamaiedge|edgekey|edgesuite|akamaized)\.net$", "Akamai", "cdn"),
    (r"\.cdn\.cloudflare\.net$", "Cloudflare", "cdn"),
    (r"\.myshopify\.com$", "Shopify", "saas"),
    (r"\.zendesk\.com$", "Zendesk", "saas"),
    (r"\.(wpengine\.com|wpenginepowered\.com)$", "WP Engine", "saas"),
    (r"\.hs-sites\.com$|\.hubspot\.net$", "HubSpot", "saas"),
    (r"\.force\.com$|\.salesforce\.com$", "Salesforce", "saas"),
    (r"\.pantheonsite\.io$", "Pantheon", "paas"),
]
ORG_PROVIDERS: list[tuple[str, str, str]] = [
    ("AMAZON", "Amazon Web Services", "cloud"), ("MICROSOFT", "Microsoft Azure", "cloud"),
    ("GOOGLE", "Google Cloud", "cloud"), ("CLOUDFLARE", "Cloudflare", "cdn"), ("AKAMAI", "Akamai", "cdn"),
    ("FASTLY", "Fastly", "cdn"), ("DIGITALOCEAN", "DigitalOcean", "cloud"), ("OVH", "OVHcloud", "cloud"),
    ("HETZNER", "Hetzner", "cloud"), ("ALIBABA", "Alibaba Cloud", "cloud"), ("ORACLE", "Oracle Cloud", "cloud"),
    ("LINODE", "Akamai (Linode)", "cloud"), ("VULTR", "Vultr", "cloud"),
]


def provider_from_cname(cname: str | None) -> dict | None:
    if not cname:
        return None
    c = cname.lower().rstrip(".")
    for pattern, name, kind in CNAME_PROVIDERS:
        if re.search(pattern, c):
            return {"provider": name, "type": kind, "evidence": f"CNAME → {c}"}
    return None


def provider_from_org(org: str | None, network: str | None) -> dict | None:
    blob = f"{org or ''} {network or ''}".upper()
    for key, name, kind in ORG_PROVIDERS:
        if key in blob:
            return {"provider": name, "type": kind, "evidence": f"IP network owner: {org or network}"}
    return None


def days_until(iso: str | None, now: datetime | None = None) -> int | None:
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt - (now or datetime.now(timezone.utc))).days
