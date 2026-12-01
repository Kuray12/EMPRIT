"""Phishing analyzer: URL, domain and email-header analysis with an evidence-backed verdict.

Safety: the analyzer contacts only public addresses on web ports (80/443/8080/8443), never executes
JavaScript, follows at most 8 redirects and reads at most 1 MB per response. Pasted email headers are
parsed in memory; only the parsed summary is stored, never the raw headers.

Verdicts: malicious, suspicious, potentially_malicious, benign, inconclusive. "Malicious" requires a
strong indicator (phishing-feed listing, or a credential form impersonating a brand off its domain);
"benign" requires a completed analysis with positive trust signals. Otherwise the verdict stays modest.
"""
from __future__ import annotations

import html
import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.parser import HeaderParser
from email.utils import getaddresses, parseaddr
from urllib.parse import urljoin, urlparse

import dns.exception
import dns.resolver
from sqlalchemy import select

from ..db import system_tx
from ..models.threat import PhishFeed
from ..scanning import checks, intel
from ..scanning.scope import is_public
from .brand import decode_html, label_of, rdap_details, similarity

WEB_PORTS = {80, 443, 8080, 8443}
MAX_HOPS = 8
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "rest", "cam", "icu", "sbs",
                   "cfd", "buzz", "monster", "quest", "support", "live", "lol", "cyou", "beauty"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "s.id", "cutt.ly", "is.gd", "rb.gy", "shorturl.at", "goo.gl", "ow.ly", "buff.ly", "t.ly", "tiny.cc"}
FREEMAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com", "proton.me", "protonmail.com", "icloud.com",
            "gmx.com", "mail.com", "yandex.com", "zoho.com", "yahoo.co.id"}
COMMON_BRANDS = ["microsoft", "office365", "outlook", "onedrive", "sharepoint", "google", "gmail", "apple", "icloud", "paypal", "amazon",
                 "netflix", "facebook", "instagram", "whatsapp", "telegram", "linkedin", "dhl", "fedex", "docusign", "dropbox", "adobe",
                 "bca", "klikbca", "mandiri", "livin", "bri", "brimo", "bni", "bsi", "gopay", "ovo", "dana", "tokopedia", "shopee",
                 "binance", "coinbase", "metamask", "steam"]
SHARED_PLATFORMS = {"workers.dev", "pages.dev", "github.io", "web.app", "firebaseapp.com", "netlify.app", "vercel.app", "herokuapp.com",
                    "glitch.me", "blogspot.com", "weebly.com", "wixsite.com", "webflow.io", "ngrok.io", "ngrok-free.app", "000webhostapp.com",
                    "azurewebsites.net", "appspot.com", "repl.co", "replit.dev", "r2.dev", "onrender.com", "fly.dev", "surge.sh",
                    "sharepoint.com", "godaddysites.com", "square.site", "carrd.co", "notion.site", "googleusercontent.com"}
HOMO_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def unhomoglyph(label: str) -> str:
    return label.lower().translate(HOMO_MAP).replace("rn", "m").replace("vv", "w")


def impersonated(label: str, brands: list[str]) -> list[str]:
    """Brands a domain label imitates: contains the brand after undoing digit/letter look-alikes, or is
    very similar to it, without being exactly the brand."""
    norm = unhomoglyph(label)
    parts = [p for p in re.split(r"[-.]", norm) if p]
    lure = {"secure", "login", "signin", "verify", "support", "account", "service", "services", "help", "online", "id", "auth", "update", "billing", "pay", "mail"}
    out = []
    for b in brands:
        if len(b) < 4 or label == b:
            continue
        for p in parts:
            if (p == b or similarity(p, b) >= 85
                    or (p.startswith(b) and p[len(b):] in lure) or (p.endswith(b) and p[:-len(b)] in lure)):
                out.append(b)
                break
    return out


LURE_WORDS = re.compile(r"(login|log-in|signin|sign-in|verify|verification|secure|update|account|wallet|unlock|suspend|confirm|billing|"
                        r"invoice|password|reset|auth|webmail)", re.I)
JS_INDICATORS: list[tuple[str, re.Pattern, int, str]] = [
    ("js_exfil_telegram", re.compile(rb"api\.telegram\.org/bot", re.I), 30, "Script posts data to a Telegram bot (common phishing-kit exfiltration)"),
    ("js_exfil_discord", re.compile(rb"discord(app)?\.com/api/webhooks", re.I), 30, "Script posts data to a Discord webhook"),
    ("js_eval_decode", re.compile(rb"eval\s*\(\s*(atob|unescape|decodeURIComponent)\s*\(", re.I), 15, "Obfuscated code executed via eval(atob/unescape(...))"),
    ("js_docwrite_unescape", re.compile(rb"document\.write\s*\(\s*(unescape|atob)\s*\(", re.I), 15, "Page content written from encoded data"),
    ("js_fromcharcode", re.compile(rb"(String\.fromCharCode\([^)]{200,})", re.I), 10, "Long String.fromCharCode sequence (obfuscation)"),
    ("js_large_base64", re.compile(rb"[A-Za-z0-9+/]{8000,}={0,2}"), 10, "Large embedded base64 blob"),
    ("js_keylogger", re.compile(rb"addEventListener\s*\(\s*['\"]key(down|press|up)['\"]", re.I), 5, "Keyboard event capture"),
    ("js_ip_lookup", re.compile(rb"(ipapi\.co|ipinfo\.io|ip-api\.com|api\.ipify\.org)", re.I), 5, "Looks up the visitor's IP address (victim profiling)"),
    ("js_antidebug", re.compile(rb"(contextmenu['\"][^;]{0,80}preventDefault|debugger;)", re.I), 5, "Blocks right-click / anti-debugging"),
]
# All page patterns run on attacker-controlled bytes inside the API process, so each one is linear:
# a tag is matched only up to the next '<' or '>' (every start position stops at the next tag), and
# attributes are read from the isolated tag in one pass instead of chained unbounded scans.
TITLE_OPEN = re.compile(rb"<title\b[^<>]*>", re.I)
FORM = re.compile(rb"<form\b[^<>]*>", re.I)
ACTION = re.compile(rb"action\s*=\s*[\"']?([^\"'\s<>]+)", re.I)
TAG = re.compile(rb"<(input|meta)\b([^<>]*)>?", re.I)
ATTR = re.compile(rb"(?<![\w:-])([\w:-]+)\s*=\s*(\"[^\"<>]*\"|'[^'<>]*'|[^\s\"'<>]+)")
URL_IN = re.compile(rb"url\s*=\s*['\"]?([^'\"\s<>]+)", re.I)
JS_REDIRECT = re.compile(rb"(window|document|top)\.location(\.href)?\s*=\s*[\"']([^\"'\n<>]{1,2048})", re.I)


def _title(body: bytes) -> bytes | None:
    m = TITLE_OPEN.search(body)
    if not m:
        return None
    end = body.lower().find(b"</title>", m.end())
    return body[m.end():end] if end >= 0 else None


def _attrs(raw: bytes) -> dict[bytes, bytes]:
    return {k.lower(): v.strip(b"\"'") for k, v in ATTR.findall(raw)}


def _tags(body: bytes) -> tuple[bool, bytes | None]:
    """(page has a password input, meta-refresh target) from a single linear pass over tags."""
    has_pw, refresh = False, None
    for m in TAG.finditer(body):
        a = _attrs(m.group(2))
        if m.group(1).lower() == b"input":
            has_pw = has_pw or a.get(b"type", b"").lower() == b"password"
        elif refresh is None and a.get(b"http-equiv", b"").lower() == b"refresh":
            u = URL_IN.search(a.get(b"content", b""))
            refresh = u.group(1) if u else None
    return has_pw, refresh


class AnalysisError(ValueError):
    pass


@dataclass
class Report:
    indicators: list[dict] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    completed: bool = False           # the main object was reachable/parsable
    strong: bool = False              # an indicator strong enough for "malicious"
    trust: int = 0                    # count of positive trust signals

    def add(self, key: str, weight: int, text: str, *, severity: str | None = None, strong: bool = False, evidence=None) -> None:
        sev = severity or ("high" if weight >= 25 else "medium" if weight >= 10 else "low" if weight > 0 else "info")
        self.indicators.append({"id": key, "weight": weight, "severity": sev, "text": text, "evidence": evidence})
        self.strong = self.strong or strong
        if weight < 0:
            self.trust += 1


def verdict(rep: Report) -> tuple[str, str, int]:
    score = max(0, min(100, sum(i["weight"] for i in rep.indicators if i["weight"] > 0) - 5 * rep.trust))
    if rep.strong and score >= 50:
        v = "malicious"
    elif score >= 45:
        v = "suspicious"
    elif score >= 20:
        v = "potentially_malicious"
    elif rep.completed and rep.trust >= 1:
        v = "benign"
    else:
        v = "inconclusive"
    positives = sum(1 for i in rep.indicators if i["weight"] >= 10)
    if v == "malicious" or (v in ("suspicious", "benign") and rep.completed and (positives >= 3 or rep.trust >= 2)):
        conf = "high"
    elif rep.completed:
        conf = "medium"
    else:
        conf = "low"
    return v, conf, score


# ------------------------------------------------------------------ helpers
def _public_ip(host: str) -> str | None:
    try:
        ip = ipaddress.ip_address(host)
        return str(ip) if is_public(ip) else None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return None
    for i in infos:
        ip = ipaddress.ip_address(i[4][0])
        if is_public(ip):
            return str(ip)
    return None


def _dns(name: str) -> dict:
    r = dns.resolver.Resolver()
    r.timeout, r.lifetime = 3, 5
    out: dict = {}
    for t in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            out[t] = sorted(str(x).rstrip(".").strip('"') for x in r.resolve(name, t))[:20]
        except dns.resolver.NXDOMAIN:
            return {"nxdomain": True}
        except dns.exception.DNSException:
            out[t] = []
    return out


def _cert(host: str, ip: str, port: int) -> dict | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=6) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            der = t.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return None
    info = checks._cert_info(der) if der else None
    if info is None:
        return None
    vctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=6) as s, vctx.wrap_socket(s, server_hostname=host):
            info["trusted"] = True
    except (OSError, ssl.SSLError) as exc:
        info["trusted"], info["trust_error"] = False, str(exc)[:160]
    return info


def _feed_hit(url: str | None, host: str) -> list[str]:
    with system_tx() as db:
        rows = db.scalars(select(PhishFeed.url).where(PhishFeed.host == host).limit(10)).all()
    if url and url in rows:
        return [url]
    return list(rows)


def _age_days(rd: dict) -> int | None:
    if not rd.get("registered"):
        return None
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(rd["registered"].replace("Z", "+00:00"))).days
    except ValueError:
        return None


def _brand_hits(text: str, brands: list[str]) -> list[str]:
    t = text.lower()
    return sorted({b for b in brands if len(b) >= 3 and re.search(rf"(?<![a-z0-9]){re.escape(b)}(?![a-z0-9])", t)})


# ------------------------------------------------------------------ domain & URL
def domain_checks(rep: Report, host: str, own: set[str], brands: list[str], own_labels: list[str]) -> dict:
    reg = intel.registrable(host)
    info = {"host": host, "registrable": reg}
    platform = next((p for p in SHARED_PLATFORMS if host == p or host.endswith("." + p)), None)
    if platform:
        info["shared_platform"] = platform
        rep.add("shared_platform", 5, f"Hosted on {platform}, a platform where anyone can publish; the platform's reputation and age say nothing about this site")
        hits = _feed_hit(None, host)
        if hits:
            rep.add("feed_listed_host", 55, "Host appears in the OpenPhish phishing feed", strong=True, evidence=hits[:5])
        return info
    d = _dns(reg)
    info["dns"] = d
    if d.get("nxdomain"):
        rep.add("nxdomain", 0, f"{reg} does not exist in DNS (NXDOMAIN); the site may already be taken down.", severity="info")
        return info
    rd = rdap_details(reg)
    info["registration"] = rd
    age = _age_days(rd)
    if age is not None:
        if age <= 30:
            rep.add("domain_new", 25, f"Domain registered {age} day(s) ago", evidence=rd.get("registered"))
        elif age <= 90:
            rep.add("domain_young", 15, f"Domain registered {age} days ago", evidence=rd.get("registered"))
        elif age >= 365:
            rep.add("domain_established", -10, f"Domain registered {age // 365} year(s) ago", evidence=rd.get("registered"))
    if reg in own:
        rep.add("own_domain", -30, f"{reg} belongs to your organization's verified scope")
    else:
        label = label_of(reg)
        for b in own_labels:
            s = similarity(label, b)
            if s >= 75 or (b in label and label != b):
                rep.add("lookalike_own", 40, f"{reg} resembles your brand '{b}' ({s}% similar)", strong=s >= 85, evidence={"brand": b, "similarity": s})
                break
    if reg not in own:
        imit = [b for b in impersonated(label_of(reg), brands) if b not in own_labels]
        if imit:
            rep.add("brand_lookalike_domain", 30, f"{reg} imitates the brand '{imit[0]}'", evidence={"brand": imit[0], "normalised": unhomoglyph(label_of(reg))})
            info["imitates"] = imit[:3]
    hits = _feed_hit(None, host)
    if hits:
        rep.add("feed_listed_host", 55, "Host appears in the OpenPhish phishing feed", strong=True, evidence=hits[:5])
    if host.startswith("xn--") or ".xn--" in host:
        try:
            rep.add("punycode", 20, f"Internationalised (punycode) name, displayed as {host.encode().decode('idna')}", evidence=host)
        except UnicodeError:
            rep.add("punycode", 20, "Internationalised (punycode) name", evidence=host)
    tld = reg.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        rep.add("suspicious_tld", 10, f".{tld} is a TLD frequently abused for phishing")
    if host.count(".") >= 4:
        rep.add("deep_subdomain", 10, f"Unusually deep subdomain ({host.count('.') + 1} labels)")
    off_domain = [b for b in _brand_hits(host.replace(".", " ").replace("-", " "), brands) if b != label_of(reg)]
    if off_domain and reg not in own:
        rep.add("brand_in_hostname", 20, f"Brand name in the hostname but not the registered domain: {', '.join(off_domain)}", evidence=host)
    return info


def page_checks(rep: Report, body: bytes, final_url: str, brands: list[str], own: set[str]) -> dict:
    host = (urlparse(final_url).hostname or "").lower()
    reg = intel.registrable(host)
    raw_title = _title(body)
    title = re.sub(r"\s+", " ", html.unescape(decode_html(raw_title))).strip()[:200] if raw_title is not None else None
    info: dict = {"title": title, "size": len(body)}
    has_pw, refresh = _tags(body)
    info["password_field"] = has_pw
    actions = []
    for f in FORM.finditer(body):
        m = ACTION.search(f.group(0))
        if m:
            actions.append(urljoin(final_url, m.group(1).decode("utf-8", "replace"))[:300])
    info["form_actions"] = actions[:10]
    ext = [a for a in actions if (urlparse(a).hostname or host).lower() not in (host,) and intel.registrable((urlparse(a).hostname or host).lower()) != reg]
    page_brands = _brand_hits(f"{title or ''} {body[:200000].decode('utf-8', 'replace')}", brands)
    foreign = [b for b in page_brands if b != label_of(reg)]
    info["brands_on_page"] = page_brands[:10]
    if has_pw:
        rep.add("password_form", 15, "Page asks for a password")
        if final_url.startswith("http://"):
            rep.add("password_over_http", 15, "Password form served without TLS")
    if has_pw and foreign and reg not in own:
        rep.add("credential_impersonation", 35, f"Credential form on a page branded as {', '.join(foreign[:3])} outside that brand's domain",
                strong=True, evidence={"title": title, "brands": foreign[:5]})
    elif foreign and reg not in own and title and _brand_hits(title, foreign):
        rep.add("brand_title", 15, f"Page title uses another brand: {title}")
    if ext:
        rep.add("external_form_action", 20, "Form submits to a different domain", evidence=ext[:3])
    for key, rx, w, text in JS_INDICATORS:
        if rx.search(body):
            rep.add(key, w, text)
    js = None if refresh is not None else JS_REDIRECT.search(body)
    if refresh is not None or js:
        target = (refresh if refresh is not None else js.group(3)).decode("utf-8", "replace")[:300]
        info["client_side_redirect"] = target
        rep.add("client_redirect", 5, "Client-side redirect (meta refresh / JavaScript) — not followed", evidence=target)
    return info


def analyze_url(url: str, *, own: set[str], brands: list[str], own_labels: list[str]) -> Report:
    url = url.strip()
    if not re.match(r"^https?://", url, re.I):
        url = "http://" + url
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise AnalysisError("Only http(s) URLs can be analysed.")
    rep = Report()
    host = u.hostname.lower()
    rep.evidence["input"] = {"url": url[:2000], "host": host}
    if "@" in (u.netloc or ""):
        rep.add("userinfo_in_url", 25, "URL contains '@' before the host (the real destination is hidden)")
    if len(url) > 120:
        rep.add("long_url", 5, f"Long URL ({len(url)} characters)")
    try:
        ipaddress.ip_address(host)
        rep.add("ip_literal", 25, "URL uses a raw IP address instead of a domain")
    except ValueError:
        pass
    if host in SHORTENERS:
        rep.add("shortener", 10, f"URL shortener ({host}) hides the destination; the redirect chain below shows it")
    if LURE_WORDS.search(u.path + "?" + (u.query or "")) and (_brand_hits(url, brands)):
        rep.add("lure_path", 10, "Path combines a brand with login/verify/update wording")
    if _feed_hit(url, host):
        rep.add("feed_listed_url", 60, "URL is listed in the OpenPhish phishing feed", strong=True)
    rep.evidence["domain"] = domain_checks(rep, host, own, brands, own_labels)
    # redirect chain (no JavaScript is executed)
    chain = []
    cur = url
    final = None
    for _ in range(MAX_HOPS):
        p = urlparse(cur)
        h = (p.hostname or "").lower()
        port = p.port or (443 if p.scheme == "https" else 80)
        if port not in WEB_PORTS:
            chain.append({"url": cur[:500], "error": f"port {port} not analysed (web ports only)"})
            break
        ip = _public_ip(h)
        if ip is None:
            chain.append({"url": cur[:500], "error": "does not resolve to a public address"})
            break
        r = checks.fetch(p.scheme, h, ip, port, (p.path or "/") + (f"?{p.query}" if p.query else ""), timeout=10)
        if r is None:
            chain.append({"url": cur[:500], "ip": ip, "error": "no response"})
            break
        hop = {"url": cur[:500], "ip": ip, "status": r.status, "server": r.header("server")}
        chain.append(hop)
        loc = r.header("location")
        if r.status in (301, 302, 303, 307, 308) and loc:
            nxt = urljoin(cur, loc)
            hop["location"] = nxt[:500]
            cur = nxt
            continue
        final = (cur, r)
        break
    rep.evidence["redirect_chain"] = chain
    hosts = {intel.registrable((urlparse(h["url"]).hostname or "").lower()) for h in chain}
    if len(hosts) >= 3:
        rep.add("multi_domain_redirects", 15, f"Redirects across {len(hosts)} different domains", evidence=sorted(hosts))
    if final:
        furl, r = final
        fhost = (urlparse(furl).hostname or "").lower()
        rep.completed = True
        if fhost != host:
            rep.evidence["final_domain"] = domain_checks(rep, fhost, own, brands, own_labels)
            if _feed_hit(furl, fhost):
                rep.add("feed_listed_final", 60, "Final URL is listed in the OpenPhish phishing feed", strong=True)
        rep.evidence["page"] = page_checks(rep, r.body[:1024 * 1024], furl, brands, own)
        if furl.startswith("https://"):
            p = urlparse(furl)
            ip = _public_ip(fhost)
            cert = _cert(fhost, ip, p.port or 443) if ip else None
            rep.evidence["certificate"] = cert
            if cert:
                try:
                    age = (datetime.now(timezone.utc) - datetime.fromisoformat(cert["not_before"])).days
                except ValueError:
                    age = None
                if age is not None and age <= 7:
                    rep.add("new_certificate", 5, f"Certificate issued {age} day(s) ago")
                if cert.get("trusted") is False:
                    rep.add("untrusted_certificate", 10, "Certificate is not trusted for this name")
                elif cert.get("trusted"):
                    rep.add("trusted_certificate", 0, "Valid, publicly trusted certificate (informational: phishing sites use them too)", severity="info")
    return rep


def analyze_domain(domain: str, **kw) -> Report:
    d = domain.strip().lower().rstrip(".")
    d = re.sub(r"^https?://", "", d).split("/")[0]
    if not re.fullmatch(r"[a-z0-9.-]{3,253}", d) or "." not in d:
        raise AnalysisError("Enter a valid domain name.")
    rep = analyze_url(f"https://{d}/", **kw)
    rep.evidence["input"] = {"domain": d}
    return rep


# ------------------------------------------------------------------ email headers
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy|bestguesspass)", re.I)
RECEIVED_IP = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{3,})\]", re.I)


def spf_check(domain: str, ip: str, depth: int = 0, lookups: list | None = None) -> str:
    """Minimal SPF evaluation (RFC 7208 subset: ip4, ip6, a, mx, include, redirect, all). Returns
    pass/fail/softfail/neutral/none/permerror."""
    lookups = lookups if lookups is not None else [0]
    if depth > 10 or lookups[0] > 10:
        return "permerror"
    r = dns.resolver.Resolver()
    r.timeout, r.lifetime = 3, 5
    try:
        txt = [b"".join(x.strings).decode("utf-8", "replace") for x in r.resolve(domain, "TXT")]
    except dns.exception.DNSException:
        return "none"
    recs = [t for t in txt if t.lower().startswith("v=spf1")]
    if len(recs) != 1:
        return "none" if not recs else "permerror"
    addr = ipaddress.ip_address(ip)
    redirect = None
    for term in recs[0].split()[1:]:
        q = "+"
        if term[0] in "+-~?":
            q, term = term[0], term[1:]
        mech, _, val = term.partition(":")
        mech = mech.lower()
        hit = False
        try:
            if mech in ("ip4", "ip6"):
                hit = addr in ipaddress.ip_network(val, strict=False)
            elif mech in ("a", "mx"):
                lookups[0] += 1
                if lookups[0] > 10:   # RFC 7208 §4.6.4: at most 10 DNS-querying terms in total
                    return "permerror"
                name = (val.split("/")[0] or domain)
                hosts = [name] if mech == "a" else [str(x.exchange).rstrip(".") for x in r.resolve(name, "MX")]
                for h in hosts[:10]:
                    for t in ("A", "AAAA"):
                        try:
                            if any(addr == ipaddress.ip_address(str(a)) for a in r.resolve(h, t)):
                                hit = True
                        except dns.exception.DNSException:
                            pass
            elif mech == "include":
                lookups[0] += 1
                if lookups[0] > 10:
                    return "permerror"
                res = spf_check(val, ip, depth + 1, lookups)
                hit = res == "pass"
                if res == "permerror":
                    return "permerror"
            elif mech == "all":
                hit = True
            elif term.lower().startswith("redirect="):
                redirect = term.split("=", 1)[1]
        except (ValueError, dns.exception.DNSException):
            continue
        if hit:
            return {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}[q]
    if redirect:
        lookups[0] += 1
        return spf_check(redirect, ip, depth + 1, lookups)
    return "neutral"


def dmarc_policy(domain: str) -> str | None:
    r = dns.resolver.Resolver()
    r.timeout, r.lifetime = 3, 5
    for d in (domain, intel.registrable(domain)):
        try:
            for x in r.resolve(f"_dmarc.{d}", "TXT"):
                t = b"".join(x.strings).decode("utf-8", "replace")
                if t.lower().startswith("v=dmarc1"):
                    m = re.search(r"\bp\s*=\s*(\w+)", t, re.I)
                    return (m.group(1).lower() if m else "none")
        except dns.exception.DNSException:
            continue
    return None


def analyze_email(raw: str, *, own: set[str], brands: list[str], own_labels: list[str], org_name: str | None = None) -> Report:
    if len(raw) > 65536:
        raise AnalysisError("Paste only the message headers (64 KB maximum).")
    head = raw.split("\n\n", 1)[0] if "\nReceived:" in raw.split("\n\n", 1)[0] or "\nFrom:" in raw.split("\n\n", 1)[0] else raw
    msg = HeaderParser().parsestr(head)
    if not msg.get("From") and not msg.get_all("Received"):
        raise AnalysisError("No From or Received headers found. Paste the full original headers of the message.")
    rep = Report()
    disp, from_addr = parseaddr(msg.get("From", ""))
    from_dom = from_addr.rsplit("@", 1)[-1].lower() if "@" in from_addr else ""
    reply = [a for _, a in getaddresses(msg.get_all("Reply-To", []))]
    rpath = parseaddr(msg.get("Return-Path", ""))[1]
    rpath_dom = rpath.rsplit("@", 1)[-1].lower() if "@" in rpath else ""
    received = msg.get_all("Received", []) or []
    hops = []
    for h in received:
        ips = [i for i in RECEIVED_IP.findall(h)]
        hops.append({"header": re.sub(r"\s+", " ", h)[:300], "ips": ips[:3]})
    origin_ip = None
    for hop in reversed(hops):
        for i in hop["ips"]:
            try:
                if ipaddress.ip_address(i).is_global:
                    origin_ip = i
                    break
            except ValueError:
                continue
        if origin_ip:
            break
    auth = {}
    for ar in msg.get_all("Authentication-Results", []) or []:
        for k, v in AUTH_RE.findall(ar):
            auth.setdefault(k.lower(), v.lower())
    dkim = []
    for sig in msg.get_all("DKIM-Signature", []) or []:
        d = re.search(r"\bd\s*=\s*([^;\s]+)", sig)
        s = re.search(r"\bs\s*=\s*([^;\s]+)", sig)
        dkim.append({"d": d.group(1).lower() if d else None, "s": s.group(1) if s else None})
    rep.evidence["email"] = {
        "from": {"display_name": disp[:200] or None, "address": from_addr[:320]}, "reply_to": reply[:3], "return_path": rpath[:320] or None,
        "subject": (msg.get("Subject") or "")[:300], "date": msg.get("Date"), "message_id": (msg.get("Message-ID") or "")[:300],
        "received_hops": len(hops), "received": hops[:15], "originating_ip": origin_ip,
        "authentication_results": auth, "dkim_signatures": dkim[:5],
    }
    rep.completed = bool(from_dom)
    if not from_dom:
        rep.add("no_from", 10, "No valid From address")
        return rep
    # receiver's verdicts (from Authentication-Results)
    for k, bad, w in (("spf", ("fail",), 30), ("spf", ("softfail",), 15), ("dkim", ("fail",), 20), ("dmarc", ("fail",), 30)):
        if auth.get(k) in bad:
            rep.add(f"{k}_{auth[k]}", w, f"Receiving server recorded {k.upper()}={auth[k]}")
    if auth.get("spf") == "pass" and auth.get("dkim") == "pass" and auth.get("dmarc") == "pass":
        rep.add("auth_aligned", -20, "SPF, DKIM and DMARC all passed at the receiving server")
    # our own live checks
    live = {}
    if origin_ip:
        envelope = rpath_dom or from_dom
        live["spf_domain"], live["spf_ip"] = envelope, origin_ip
        live["spf"] = spf_check(envelope, origin_ip)
        if live["spf"] == "fail" and "spf" not in auth:
            rep.add("spf_live_fail", 25, f"Originating IP {origin_ip} is not authorised by the SPF record of {envelope}")
    live["dmarc_policy"] = dmarc_policy(from_dom)
    if live["dmarc_policy"] in (None, "none"):
        rep.add("dmarc_weak", 5, f"{from_dom} has {'no DMARC record' if live['dmarc_policy'] is None else 'DMARC p=none'}: spoofing it is not blocked")
    if dkim and not any(d["d"] and (d["d"] == from_dom or from_dom.endswith("." + d["d"]) or d["d"].endswith("." + from_dom)) for d in dkim):
        rep.add("dkim_unaligned", 10, "DKIM signature domain does not match the From domain", evidence=[d["d"] for d in dkim])
    live["dkim"] = "DKIM signatures cannot be verified from headers alone (the body is needed); the receiver's result is shown above."
    rep.evidence["live_checks"] = live
    if reply and any(a.rsplit("@", 1)[-1].lower() != from_dom for a in reply if "@" in a):
        rd = [a.rsplit("@", 1)[-1].lower() for a in reply if "@" in a]
        rep.add("reply_to_mismatch", 20 if any(d in FREEMAIL for d in rd) else 15, f"Replies go to a different domain ({', '.join(rd)})")
    if rpath_dom and intel.registrable(rpath_dom) != intel.registrable(from_dom):
        rep.add("return_path_mismatch", 5, f"Envelope sender domain {rpath_dom} differs from From domain")
    names = [b for b in _brand_hits(disp, brands + own_labels + ([org_name.lower()] if org_name else []))]
    if names and intel.registrable(from_dom) not in own and label_of(from_dom) not in names:
        rep.add("display_name_spoof", 30 if from_dom in FREEMAIL else 20,
                f"Display name uses '{', '.join(names)}' but the address is at {from_dom}", strong=from_dom in FREEMAIL and bool(set(names) & set(own_labels)))
    rep.evidence["sender_domain"] = domain_checks(rep, from_dom, own, brands, own_labels)
    imit = set(rep.evidence["sender_domain"].get("imitates") or [])
    if imit and (imit & set(names) or auth.get("dmarc") == "fail" or auth.get("spf") == "fail"):
        rep.add("brand_spoof_confirmed", 25, f"Sender imitates '{sorted(imit)[0]}' and "
                + ("uses that brand as display name" if imit & set(names) else "fails sender authentication"), strong=True)
    return rep
