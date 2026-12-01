"""Brand monitoring: look-alike / typosquatting domains, suspicious certificates and phishing-feed hits.

Candidates come from (1) permutations of the organization's brand labels across common TLDs, resolved
in DNS, (2) Certificate Transparency (crt.sh) names containing the brand, (3) the OpenPhish feed. Each
registered candidate is enriched passively: DNS, RDAP registration data, one homepage request (public
addresses only, no JavaScript, 512 KB cap). Risk is a sum of named factors so it can be explained.
"""
from __future__ import annotations

import html
import ipaddress
import logging
import re
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import dns.exception
import dns.resolver
from sqlalchemy import select

from ..db import scoped_tx, system_tx
from ..models import Tenant
from ..models.asm import Asset, ScopeTarget
from ..models.threat import BrandDomain, BrandDomainEvent, PhishFeed, TenantThreatProfile
from ..scanning import checks, intel
from ..scanning.checks import Observation
from ..scanning.findings_engine import apply_observations
from ..scanning.scope import is_public

log = logging.getLogger("emprit.brand")
TLDS = ["com", "net", "org", "co", "io", "info", "biz", "online", "site", "xyz", "app", "shop", "id", "co.id", "my.id", "web.id"]
AFFIXES = ["login", "secure", "account", "verify", "support", "portal", "online", "auth", "sso", "mail", "pay", "id", "app", "help", "update"]
KEYBOARD = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij", "i": "uok", "o": "ipl", "p": "ol",
    "a": "qsz", "s": "awdz", "d": "sefx", "f": "drgc", "g": "fthv", "h": "gyjb", "j": "hukn", "k": "jilm", "l": "kop",
    "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
}
HOMOGLYPHS = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"], "e": ["3"], "a": ["4"], "s": ["5"],
              "m": ["rn"], "w": ["vv"], "g": ["q"], "b": ["d"], "d": ["b"]}
PARKED = re.compile(r"domain (is )?for sale|buy this domain|parked|this domain may be for sale|sedo|dan\.com|afternic|"
                    r"godaddy.*(parked|for sale)|under construction|coming soon", re.I)
PASSWORD = re.compile(rb"<input[^<>]*type\s*=\s*[\"']?password", re.I)   # linear: stops at the next tag
MAX_ENRICH = 150


_CHARSET = re.compile(rb"<meta[^>]+charset\s*=\s*[\"']?([A-Za-z0-9_-]{2,32})", re.I)


def decode_html(body: bytes, content_type: str | None = None) -> str:
    """Decode page text using the declared charset (header, then <meta>), falling back to UTF-8."""
    cs = None
    if content_type and "charset=" in content_type.lower():
        cs = content_type.lower().split("charset=", 1)[1].split(";")[0].strip().strip('"')
    if not cs:
        m = _CHARSET.search(body[:4096])
        cs = m.group(1).decode("ascii", "ignore") if m else None
    for enc in (cs, "utf-8"):
        if enc:
            try:
                return body.decode(enc)
            except (LookupError, UnicodeDecodeError):
                continue
    return body.decode("utf-8", "replace")


@dataclass
class Candidate:
    domain: str
    keyword: str
    technique: str
    sources: set[str] = field(default_factory=set)
    evidence: dict = field(default_factory=dict)


def similarity(a: str, b: str) -> int:
    """Damerau-Levenshtein similarity of two labels in percent."""
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return round(100 * (1 - d[la][lb] / max(la, lb, 1)))


def label_of(domain: str) -> str:
    reg = intel.registrable(domain.lower())
    return reg.split(".")[0]


def permutations(label: str) -> dict[str, str]:
    """Look-alike labels for a brand label -> technique name."""
    out: dict[str, str] = {}

    def add(x: str, how: str) -> None:
        if x and x != label and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) and "--" not in x:
            out.setdefault(x, how)
    n = len(label)
    for i in range(n):
        add(label[:i] + label[i + 1:], "omission")
        add(label[:i] + label[i] + label[i:], "repetition")
        if i < n - 1:
            add(label[:i] + label[i + 1] + label[i] + label[i + 2:], "transposition")
        for c in KEYBOARD.get(label[i], ""):
            add(label[:i] + c + label[i + 1:], "replacement")
        for g in HOMOGLYPHS.get(label[i], []):
            add(label[:i] + g + label[i + 1:], "homoglyph")
        if 0 < i < n:
            add(label[:i] + "-" + label[i:], "hyphenation")
        if label[i] in "aeiou":
            for v in "aeiou":
                add(label[:i] + v + label[i + 1:], "vowel-swap")
    for a in AFFIXES:
        add(f"{label}-{a}", "keyword")
        add(f"{a}-{label}", "keyword")
        add(f"{label}{a}", "keyword")
    add(label + "s", "addition")
    return out


def candidate_domains(label: str, own_tlds: set[str]) -> dict[str, tuple[str, str]]:
    """domain -> (technique, keyword). Same label on other TLDs counts as 'tld-swap'."""
    tlds = list(dict.fromkeys([*sorted(own_tlds), *TLDS]))
    out: dict[str, tuple[str, str]] = {}
    for t in tlds:
        out[f"{label}.{t}"] = ("tld-swap", label)
    for perm, how in permutations(label).items():
        for t in tlds[:8] if how == "keyword" else tlds:
            out[f"{perm}.{t}"] = (how, label)
    return out


# ------------------------------------------------------------------ DNS
def _resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    r.timeout, r.lifetime = 3, 5
    return r


class DnsUnavailable(Exception):
    """No lookup completed (SERVFAIL/REFUSED/timeout): the domain's existence is unknown."""


def registered(domain: str) -> dict | None:
    """None only on an authoritative NXDOMAIN (or a name with no records at all); otherwise the records
    found. Raises DnsUnavailable when every lookup failed, which must never be read as 'taken down'."""
    res = _resolver()
    rec: dict[str, list[str]] = {}
    failed = False
    for rtype in ("A", "AAAA", "MX", "NS"):
        try:
            rec[rtype] = sorted(str(x).rstrip(".") for x in res.resolve(domain, rtype))
        except dns.resolver.NXDOMAIN:
            return None
        except (dns.resolver.NoAnswer, dns.name.LabelTooLong):
            rec[rtype] = []
        except dns.exception.DNSException:   # NoNameservers (SERVFAIL/REFUSED), Timeout, ...
            rec[rtype] = []
            failed = True
    if not any(rec.values()):
        if failed:
            raise DnsUnavailable(domain)
        return None
    return rec


UNKNOWN: dict = {"__unknown__": True}


def lookup(domain: str):
    """registered() for bulk callers: DnsUnavailable becomes the UNKNOWN sentinel."""
    try:
        return registered(domain)
    except DnsUnavailable:
        return UNKNOWN


def is_own(host: str, own: set[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == o or host.endswith("." + o) for o in own)


# ------------------------------------------------------------------ enrichment
def rdap_details(domain: str) -> dict:
    data = intel._get_json(f"https://rdap.org/domain/{domain}")
    if not isinstance(data, dict):
        return {}
    parsed = intel.parse_rdap_domain(data)
    abuse = None
    for ent in data.get("entities", []) or []:
        for sub in ent.get("entities", []) or []:
            if "abuse" in (sub.get("roles") or []):
                for item in (sub.get("vcardArray") or [None, []])[1]:
                    if item and item[0] == "email":
                        abuse = item[3]
    return {"registered": parsed.get("created"), "expires": parsed.get("expires"), "registrar": parsed.get("registrar"),
            "registrar_abuse": abuse}


def homepage(domain: str, ips: list[str], brand: str) -> dict:
    ip = next((i for i in ips if is_public(ipaddress.ip_address(i))), None)
    if ip is None:
        return {"http": "no public address"}
    chain = []
    scheme, host, path = "https", domain, "/"
    for _ in range(4):
        r = checks.fetch(scheme, host, ip, 443 if scheme == "https" else 80, path, timeout=8)
        if r is None and scheme == "https" and not chain:
            scheme = "http"
            r = checks.fetch(scheme, host, ip, 80, path, timeout=8)
        if r is None:
            break
        chain.append({"url": r.url, "status": r.status})
        loc = r.header("location")
        if r.status in (301, 302, 303, 307, 308) and loc:
            from urllib.parse import urljoin, urlparse
            nxt = urlparse(urljoin(r.url, loc))
            chain[-1]["location"] = loc[:300]
            if nxt.hostname and nxt.hostname.lower() != host:
                return {"redirect_chain": chain, "redirects_to": nxt.hostname.lower()}
            scheme, path = nxt.scheme or scheme, (nxt.path or "/")
            continue
        body = r.body[:512 * 1024]
        t = checks.html_title(body)
        title = re.sub(r"\s+", " ", html.unescape(decode_html(t, r.header("content-type")))).strip()[:200] if t is not None else None
        low = body.lower()
        return {"redirect_chain": chain, "status": r.status, "title": title,
                "login_form": bool(PASSWORD.search(body)), "brand_mention": brand.encode() in low,
                "parked": bool(PARKED.search(body.decode("utf-8", "replace")[:20000])), "server": r.header("server")}
    return {"redirect_chain": chain, "http": "no response" if not chain else "redirect loop"}


def score(c: Candidate, sim: int, rec: dict, rd: dict, web: dict, own: set[str]) -> tuple[str, list[dict]]:
    f: list[dict] = []

    def add(points: int, text: str) -> None:
        f.append({"points": points, "factor": text})
    if "openphish" in c.sources:
        add(60, "Listed as a phishing URL by OpenPhish")
    if web.get("login_form"):
        add(30, "Serves a page with a password field")
    if web.get("brand_mention") and not web.get("parked"):
        add(20, "Page content mentions the brand")
    age = None
    if rd.get("registered"):
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(rd["registered"].replace("Z", "+00:00"))).days
        except ValueError:
            age = None
    if age is not None and age <= 30:
        add(20, f"Registered {age} day(s) ago")
    elif age is not None and age <= 180:
        add(10, f"Registered {age} days ago")
    if rec.get("MX"):
        add(10, "Has mail exchangers (can send and receive email under the look-alike name)")
    if "ct" in c.sources:
        add(5, "Recent TLS certificate issued for the name")
    if sim >= 90:
        add(10, f"Very similar to the brand ({sim}%)")
    if web.get("redirects_to") and (web["redirects_to"] in own or any(web["redirects_to"].endswith("." + d) for d in own)):
        add(-40, f"Redirects to your own domain {web['redirects_to']} (likely a defensive registration)")
    if web.get("parked"):
        add(-10, "Looks like a parked / for-sale page")
    total = sum(x["points"] for x in f)
    risk = "high" if total >= 60 else "medium" if total >= 35 else "low" if total >= 15 else "info"
    return risk, f


# ------------------------------------------------------------------ run
def tenant_brand_inputs(db, tenant_id: uuid.UUID) -> tuple[list[str], set[str]]:
    """(brand labels, own registrable domains)."""
    doms = [d.lower() for d in db.scalars(select(ScopeTarget.value).where(ScopeTarget.kind == "domain", ScopeTarget.status == "verified")).all()]
    # exact verified domains and discovered names (callers match subdomains with is_own); no heuristic
    # widening, which could turn a public suffix such as desa.id into "own" and hide real look-alikes
    own = set(doms) | {v.lower() for v in db.scalars(select(Asset.value).where(Asset.kind.in_(("domain", "subdomain")))).all()}
    prof = db.get(TenantThreatProfile, tenant_id)
    labels = [label_of(d) for d in doms]
    labels += [re.sub(r"[^a-z0-9-]", "", k.lower()) for k in (prof.brand_keywords if prof else [])]
    labels = [l for l in dict.fromkeys(labels) if len(l) >= 4]
    return labels, own


def ct_candidates(label: str, own: set[str]) -> dict[str, dict]:
    if len(label) < 5:
        return {}
    import httpx

    # crt.sh is slow for broad queries; give it a minute and accept that it may fail
    r = httpx.get("https://crt.sh/", params={"q": f"%{label}%", "output": "json", "exclude": "expired"},
                  headers={"User-Agent": intel.UA}, timeout=60)
    rows = r.json() if r.status_code == 200 and len(r.content) < 16 * 1024 * 1024 else None
    out: dict[str, dict] = {}
    if not isinstance(rows, list):
        return out
    cutoff = datetime.now(timezone.utc) - timedelta(days=90)
    for r in rows[:5000]:
        try:
            nb = datetime.fromisoformat(str(r.get("not_before", "")).replace("Z", "")).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if nb < cutoff:
            continue
        for name in str(r.get("name_value", "")).lower().split("\n"):
            name = name.strip().lstrip("*.")
            if not name or label not in name:
                continue
            reg = intel.registrable(name)
            if reg in own or any(reg.endswith("." + o) for o in own):
                continue
            out.setdefault(reg, {"certificate": {"issuer": str(r.get("issuer_name", ""))[:200], "not_before": nb.isoformat(),
                                                 "name": name[:253], "crtsh_id": r.get("id")}})
    return dict(list(out.items())[:200])


def run_for_tenant(tenant_id: uuid.UUID) -> dict:
    with scoped_tx("tenant", tenant_id) as db:
        labels, own = tenant_brand_inputs(db, tenant_id)
        prof = db.get(TenantThreatProfile, tenant_id)
        if prof is not None and not prof.brand_monitoring:
            return {"skipped": "brand monitoring disabled"}
    if not labels:
        _record(tenant_id, "No brand keywords: add a verified domain to scope or brand keywords to the threat profile.")
        return {"skipped": "no keywords"}
    # suffixes to permute over (e.g. co.id), from the registrable part of each own name
    own_tlds = {r.split(".", 1)[1] for r in (intel.registrable(d) for d in own) if "." in r}
    cands: dict[str, Candidate] = {}
    for label in labels:
        for dom, (how, kw) in candidate_domains(label, own_tlds).items():
            if not is_own(dom, own):
                cands.setdefault(dom, Candidate(dom, kw, how, {"permutation"}))
    # resolve permutations
    with ThreadPoolExecutor(max_workers=48) as pool:
        resolved = dict(zip(cands, pool.map(lookup, cands)))
    unknown = {d for d, r in resolved.items() if r is UNKNOWN}
    found: dict[str, tuple[Candidate, dict]] = {d: (cands[d], r) for d, r in resolved.items() if r and r is not UNKNOWN}
    notes = []
    for label in labels:
        try:
            for reg, ev in ct_candidates(label, own).items():
                c = found[reg][0] if reg in found else Candidate(reg, label, "keyword-in-certificate")
                c.sources.add("ct")
                c.evidence.update(ev)
                if reg not in found:
                    rec = lookup(reg)
                    if rec and rec is not UNKNOWN:
                        found[reg] = (c, rec)
        except Exception as exc:  # noqa: BLE001 - crt.sh is frequently slow; recorded, not fatal
            notes.append(f"crt.sh: {type(exc).__name__}")
        with system_tx() as db:
            hits = db.execute(select(PhishFeed.host, PhishFeed.url).where(PhishFeed.host.contains(label)).limit(200)).all()
        for host, url in hits:
            reg = intel.registrable(host)
            if is_own(host, own) or is_own(reg, own):
                continue
            c = found[reg][0] if reg in found else Candidate(reg, label, "phishing-feed")
            c.sources.add("openphish")
            c.evidence.setdefault("phishing_urls", [])
            if len(c.evidence["phishing_urls"]) < 10:
                c.evidence["phishing_urls"].append(url[:500])
            rec = lookup(reg)
            found.setdefault(reg, (c, rec if rec and rec is not UNKNOWN else {}))
    # enrich and score (most similar / most suspicious first)
    ordered = sorted(found.values(), key=lambda x: (-len(x[0].sources), -similarity(label_of(x[0].domain), x[0].keyword)))[:MAX_ENRICH]

    def enrich(item):
        c, rec = item
        ips = rec.get("A", []) + rec.get("AAAA", [])
        web = homepage(c.domain, ips, c.keyword) if ips else {"http": "no address"}
        rd = rdap_details(c.domain)
        sim = similarity(label_of(c.domain), c.keyword)
        risk, factors = score(c, sim, rec, rd, web, own)
        return c, rec, rd, web, sim, risk, factors
    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(enrich, ordered))
    stats = store(tenant_id, results, checked=({d for d in resolved} - unknown) | set(found))
    _record(tenant_id, f"{len(cands)} look-alike names checked, {len(found)} registered, {stats['high']} high / {stats['medium']} medium risk."
            + (f" Notes: {', '.join(notes)}." if notes else ""))
    return {"candidates": len(cands), "registered": len(found), **stats}


def _record(tenant_id: uuid.UUID, detail: str) -> None:
    with scoped_tx("tenant", tenant_id) as db:
        p = db.get(TenantThreatProfile, tenant_id)
        if p is None:
            p = TenantThreatProfile(tenant_id=tenant_id)
            db.add(p)
        p.last_brand_run, p.brand_run_detail = datetime.now(timezone.utc), detail[:1000]


def store(tenant_id: uuid.UUID, results: list, *, checked: set[str]) -> dict:
    now = datetime.now(timezone.utc)
    stats = {"high": 0, "medium": 0, "new": 0, "gone": 0}
    seen: set[str] = set()
    with scoped_tx("tenant", tenant_id) as db:
        obs: list[Observation] = []
        for c, rec, rd, web, sim, risk, factors in results:
            seen.add(c.domain)
            stats[risk] = stats.get(risk, 0) + 1
            ev = {"dns": rec, "registration": rd, "web": web, **c.evidence}
            row = db.scalar(select(BrandDomain).where(BrandDomain.domain == c.domain))
            if row is None:
                row = BrandDomain(tenant_id=tenant_id, domain=c.domain, keyword=c.keyword, technique=c.technique, sources=sorted(c.sources),
                                  similarity=sim, risk=risk, risk_factors=factors, evidence=ev, first_seen=now, last_seen=now, last_checked=now)
                db.add(row)
                db.flush()
                db.add(BrandDomainEvent(tenant_id=tenant_id, brand_domain_id=row.id, kind="detected", to_status="new",
                                        note=f"Detected via {', '.join(sorted(c.sources))} ({c.technique}); risk {risk}."))
                stats["new"] += 1
            else:
                if row.risk != risk:
                    db.add(BrandDomainEvent(tenant_id=tenant_id, brand_domain_id=row.id, kind="risk_changed", note=f"{row.risk} → {risk}"))
                if not row.active:
                    db.add(BrandDomainEvent(tenant_id=tenant_id, brand_domain_id=row.id, kind="reappeared", note="The domain resolves again."))
                row.sources = sorted(set(row.sources) | c.sources)
                row.similarity, row.risk, row.risk_factors, row.evidence = sim, risk, factors, ev
                row.last_seen = row.last_checked = now
                row.active = True
            if risk in ("high", "medium") and row.status not in ("benign", "false_positive"):
                obs.append(brand_observation(row))
        # previously seen domains that no longer exist: positive evidence of take-down / expiry
        for row in db.scalars(select(BrandDomain).where(BrandDomain.active.is_(True))).all():
            if row.domain in seen or row.domain not in checked:
                continue
            try:
                gone = registered(row.domain) is None
            except DnsUnavailable:
                continue  # DNS failure is not evidence of a take-down
            if gone:
                row.active, row.last_checked = False, now
                db.add(BrandDomainEvent(tenant_id=tenant_id, brand_domain_id=row.id, kind="no_longer_resolves",
                                        note="NXDOMAIN: the domain no longer exists in DNS."))
                if row.status == "takedown_requested":
                    db.add(BrandDomainEvent(tenant_id=tenant_id, brand_domain_id=row.id, kind="status_changed",
                                            from_status=row.status, to_status="taken_down", note="Take-down confirmed by DNS."))
                    row.status = "taken_down"
                obs.append(Observation("brand.lookalike_domain", "domain", row.domain, row.domain, "pass",
                                       {"domain": row.domain, "dns": "NXDOMAIN", "checked_at": now.isoformat()}, "brand", meta={}))
                stats["gone"] += 1
        if obs:
            apply_observations(db, tenant_id, None, obs, {}, source_engine="brand-monitor")
            from ..models.asm import Finding
            for row in db.scalars(select(BrandDomain).where(BrandDomain.finding_id.is_(None))).all():
                from ..scanning.findings_engine import dedupe_key
                fid = db.scalar(select(Finding.id).where(Finding.dedupe_key == dedupe_key(tenant_id, "brand.lookalike_domain", row.domain)))
                if fid:
                    row.finding_id = fid
    return stats


def brand_observation(row: BrandDomain) -> Observation:
    sev = "high" if row.risk == "high" else "medium"
    meta = {"title": f"Look-alike domain {row.domain} ({row.technique})"[:300], "category": "brand", "severity": sev,
            "confidence": "firm" if row.risk == "high" else "tentative", "risk_score": 80 if row.risk == "high" else 55,
            "source_engine": "brand-monitor",
            "details": {"domain": row.domain, "keyword": row.keyword, "technique": row.technique, "similarity": row.similarity,
                        "risk": row.risk, "risk_factors": row.risk_factors, "sources": row.sources, "brand_domain_id": str(row.id)}}
    ev = {"domain": row.domain, "risk": row.risk, "factors": [f["factor"] for f in row.risk_factors],
          "dns": (row.evidence or {}).get("dns"), "web": (row.evidence or {}).get("web"),
          "registration": (row.evidence or {}).get("registration")}
    return Observation("brand.lookalike_domain", "domain", row.domain, row.domain, "fail", ev, "brand", meta=meta)


def takedown_recommendation(row: BrandDomain) -> list[str]:
    ev = row.evidence or {}
    reg = ev.get("registration") or {}
    steps = ["Preserve evidence first: the detection record, DNS records and page details shown here (timestamps are kept)."]
    if reg.get("registrar"):
        steps.append(f"Report the domain to the registrar {reg['registrar']}"
                     + (f" at {reg['registrar_abuse']}" if reg.get("registrar_abuse") else " via its abuse contact")
                     + ", citing trademark impersonation / phishing and attaching the evidence.")
    else:
        steps.append("Find the registrar through RDAP/WHOIS and report the domain to its abuse contact.")
    if (ev.get("dns") or {}).get("A"):
        steps.append(f"Report the hosting provider of {', '.join(ev['dns']['A'][:3])} (RDAP of the IP shows the network owner and abuse contact).")
    steps.append("Submit the URL to Google Safe Browsing and Microsoft SmartScreen so browsers warn users, and to your national CERT "
                 "(in Indonesia: BSSN / ID-SIRTII) when it targets your customers.")
    if (ev.get("dns") or {}).get("MX"):
        steps.append("The domain can receive and send email: block it at your mail gateway and warn staff about messages from it.")
    steps.append("If takedown is not possible, consider a UDRP complaint or registering defensively similar names.")
    return steps
