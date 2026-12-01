"""Threat-intelligence feeds: ransomware.live (groups, leak-site claims), MITRE ATT&CK (groups,
software, techniques), OpenPhish community feed and cyber-news RSS. Parsers are pure functions so they
are tested offline; sync functions store results and keep existing data on failure (run_feed)."""
from __future__ import annotations

import hashlib
import html
import json
import logging
import re
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse

import httpx
from defusedxml import ElementTree as ET
from sqlalchemy import delete, select, text
from sqlalchemy.dialects.postgresql import insert

from ..db import system_tx
from ..intel.feeds import _feed, _feed_update, run_feed
from ..models.threat import AttackGroup, AttackTechnique, NewsItem, PhishFeed, RwGroup, RwVictim

log = logging.getLogger("emprit.threat")
RL_API = "https://api.ransomware.live/v2"
ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
OPENPHISH_URL = "https://openphish.com/feed.txt"
NEWS_SOURCES: list[tuple[str, str]] = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("SecurityWeek", "https://www.securityweek.com/feed/"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("The Record", "https://therecord.media/feed"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
]
HISTORY_MONTHS = 12


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ts(v) -> datetime | None:
    if not v or v == "None":
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00").replace(" ", "T"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _none(v):
    return None if v in (None, "", "None", "null") else v


# ------------------------------------------------------------------ ransomware.live
def norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def norm_loose(name: str) -> str:
    """lockbit3 / LockBit 3.0 / lockbit-black -> lockbit; strips trailing versions and generic words."""
    n = re.sub(r"ransomware$", "", norm(name))
    return re.sub(r"\d+$", "", n) or n


def parse_groups(rows: list[dict]) -> list[dict]:
    out = []
    for g in rows:
        name = str(g.get("name") or "").strip()[:120]
        if not name:
            continue
        alt = _none(g.get("altname"))
        alts = [a.strip() for a in re.split(r"[,/;]", alt) if a.strip()] if isinstance(alt, str) else []
        tools = g.get("tools")
        if isinstance(tools, str):
            try:
                tools = json.loads(tools.replace("'", '"'))
            except ValueError:
                tools = None
        first = _none(g.get("added_date"))
        out.append({"name": name, "altnames": alts[:20], "description": (_none(g.get("description")) or None),
                    "first_seen": date.fromisoformat(first[:10]) if first and re.match(r"\d{4}-\d\d-\d\d", first) else None,
                    "tools": tools if isinstance(tools, (list, dict)) else None, "url": _none(g.get("url"))})
    return out


def victim_key(group: str, victim: str, attack: datetime | None) -> str:
    return hashlib.sha256(f"{group.lower()}|{victim.strip().lower()}|{attack.date() if attack else ''}".encode()).hexdigest()


def parse_victims(rows: list[dict]) -> list[dict]:
    """Leak-site claims as published by ransomware.live. Onion claim URLs and screenshots are not
    stored; the attribution link points to ransomware.live."""
    out = []
    for v in rows:
        group, victim = str(v.get("group") or v.get("group_name") or "").strip(), str(v.get("victim") or v.get("post_title") or "").strip()
        if not group or not victim:
            continue
        attack = _ts(v.get("attackdate")) or _ts(v.get("published"))
        discovered = _ts(v.get("discovered")) or attack
        domain = (_none(v.get("domain")) or "").strip().lower().removeprefix("www.")[:253] or None
        country = (_none(v.get("country")) or "")[:2].upper() or None
        out.append({"key": victim_key(group, victim, attack), "group_name": group[:120], "victim": victim[:400],
                    "domain": domain, "country": country, "sector": (_none(v.get("activity")) or None),
                    "attack_date": attack, "discovered": discovered,
                    "description": (str(_none(v.get("description")) or "")[:500] or None),
                    "source_url": (_none(v.get("url")) or None)})
    return out


def store_victims(rows: list[dict]) -> int:
    if not rows:
        return 0
    with system_tx() as db:
        for i in range(0, len(rows), 500):
            chunk = rows[i:i + 500]
            stmt = insert(RwVictim).values(chunk)
            db.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={
                "sector": stmt.excluded.sector, "country": stmt.excluded.country, "domain": stmt.excluded.domain,
                "description": stmt.excluded.description}))
    return len(rows)


def _polite_get(client: httpx.Client, url: str, *, pause: float = 3.0, attempts: int = 4) -> httpx.Response:
    """ransomware.live is a free, rate-limited service: pace requests and honour 429 / Retry-After."""
    import time

    for i in range(attempts):
        time.sleep(pause if i == 0 else 0)
        r = client.get(url)
        if r.status_code != 429:
            return r
        wait = r.headers.get("retry-after")
        time.sleep(min(120, int(wait)) if wait and wait.isdigit() else 30 * (i + 1))
    return r


def sync_ransomware(client: httpx.Client) -> int:
    groups = parse_groups(_polite_get(client, f"{RL_API}/groups", pause=0).raise_for_status().json())
    with system_tx() as db:
        for g in groups:
            stmt = insert(RwGroup).values(**g, updated_at=_now())
            db.execute(stmt.on_conflict_do_update(index_elements=["name"], set_={k: stmt.excluded[k] for k in g if k != "name"} | {"updated_at": _now()}))
    feed = _feed("ransomware_live")
    loaded = set((feed.cursor or {}).get("months", []))
    today = _now().date()
    months = []
    y, m = today.year, today.month
    for _ in range(HISTORY_MONTHS):
        months.append(f"{y}/{m:02d}")
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    n = 0
    for mo in months:
        # the current month is refreshed each run; earlier months are loaded once
        if mo in loaded and mo != months[0]:
            continue
        r = _polite_get(client, f"{RL_API}/victims/{mo}")
        if r.status_code == 200:
            n += store_victims(parse_victims(r.json()))
            loaded.add(mo)
            _feed_update("ransomware_live", cursor={"months": sorted(loaded)[-24:]})   # progress survives a later failure
    n += store_victims(parse_victims(_polite_get(client, f"{RL_API}/recentvictims").raise_for_status().json()))
    link_groups_to_attack()
    _feed_update("ransomware_live", cursor={"months": sorted(loaded)[-24:]})
    from .ransomware import match_tenant_claims
    match_tenant_claims()
    return n


def link_groups_to_attack() -> None:
    with system_tx() as db:
        # Only ATT&CK objects described as ransomware are candidates, so a ransomware brand that shares a
        # name with an unrelated espionage group (e.g. "Inception") is not linked to it.
        attack = [a for a in db.scalars(select(AttackGroup)).all() if re.search(r"ransom", a.description or "", re.I)]
        index: dict[str, set[str]] = {}
        for a in attack:
            for n in [a.name, *a.aliases]:
                keys = {norm(n)} | ({norm_loose(n)} if a.kind == "software" else set())
                for k in keys:
                    if len(k) >= 4:
                        index.setdefault(k, set()).add(a.id)
        for g in db.scalars(select(RwGroup)).all():
            ids: set[str] = set()
            for n in [g.name, *g.altnames]:
                for k in {norm(n), norm_loose(n)}:
                    ids |= index.get(k, set())
            g.attack_ids = sorted(ids)


# ------------------------------------------------------------------ MITRE ATT&CK
def _ext_id(obj: dict) -> tuple[str | None, str | None]:
    for r in obj.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id"), r.get("url")
    return None, None


def parse_attack(bundle: dict) -> tuple[list[dict], list[dict]]:
    objs = [o for o in bundle.get("objects", []) if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by_ref = {o["id"]: o for o in objs if "id" in o}
    techniques, actors = [], []
    for o in objs:
        if o.get("type") == "attack-pattern":
            tid, url = _ext_id(o)
            if tid:
                techniques.append({"id": tid, "name": o.get("name", "")[:200],
                                   "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
                                   "url": url})
    uses: dict[str, set[str]] = {}
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "uses":
            tgt = by_ref.get(o.get("target_ref", ""))
            if tgt and tgt.get("type") == "attack-pattern":
                tid, _ = _ext_id(tgt)
                if tid:
                    uses.setdefault(o["source_ref"], set()).add(tid)
    for o in objs:
        kind = {"intrusion-set": "group", "malware": "software", "tool": "software"}.get(o.get("type", ""))
        if not kind:
            continue
        gid, url = _ext_id(o)
        if not gid:
            continue
        aliases = [a for a in (o.get("aliases") or o.get("x_mitre_aliases") or []) if a != o.get("name")]
        actors.append({"id": gid, "kind": kind, "name": o.get("name", "")[:200], "aliases": aliases[:30],
                       "description": re.sub(r"\(Citation:[^)]*\)", "", o.get("description") or "").strip()[:4000] or None,
                       "techniques": sorted(uses.get(o["id"], set())), "url": url, "modified": _ts(o.get("modified"))})
    return techniques, actors


def sync_attack(client: httpx.Client) -> int:
    r = client.get(ATTACK_URL, timeout=300)
    r.raise_for_status()
    techniques, actors = parse_attack(r.json())
    with system_tx() as db:
        for t in techniques:
            stmt = insert(AttackTechnique).values(**t)
            db.execute(stmt.on_conflict_do_update(index_elements=["id"], set_={k: stmt.excluded[k] for k in t if k != "id"}))
        for a in actors:
            stmt = insert(AttackGroup).values(**a)
            db.execute(stmt.on_conflict_do_update(index_elements=["id"], set_={k: stmt.excluded[k] for k in a if k != "id"}))
    link_groups_to_attack()
    return len(techniques) + len(actors)


# ------------------------------------------------------------------ OpenPhish
def parse_openphish(body: str) -> list[dict]:
    out = []
    for line in body.splitlines():
        u = line.strip()
        if not u.startswith(("http://", "https://")) or len(u) > 2000:
            continue
        host = (urlparse(u).hostname or "").lower()
        if host:
            out.append({"url_hash": hashlib.sha256(u.encode()).hexdigest(), "url": u, "host": host, "source": "openphish"})
    return out


def sync_openphish(client: httpx.Client) -> int:
    rows = parse_openphish(client.get(OPENPHISH_URL).raise_for_status().text)
    now = _now()
    with system_tx() as db:
        for i in range(0, len(rows), 500):
            stmt = insert(PhishFeed).values([{**r, "first_seen": now, "last_seen": now} for r in rows[i:i + 500]])
            db.execute(stmt.on_conflict_do_update(index_elements=["url_hash"], set_={"last_seen": now}))
        db.execute(delete(PhishFeed).where(PhishFeed.last_seen < now - timedelta(days=30)))
    return len(rows)


# ------------------------------------------------------------------ cyber news
_TAG = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
STOP = {"a", "an", "the", "to", "of", "in", "on", "for", "and", "or", "with", "by", "as", "is", "are", "at", "from", "after",
        "over", "new", "its", "via", "be", "has", "have", "this", "that", "into", "how", "why", "what", "now"}
CATEGORY_RULES: list[tuple[str, re.Pattern]] = [
    ("vulnerability", re.compile(r"\b(CVE-\d|vulnerabilit|flaw|patch(es|ed)?|bug|security update|zero[- ]day|0-day)\b", re.I)),
    ("exploit", re.compile(r"\b(exploit(ed|ation|s)?|actively exploited|in the wild|proof[- ]of[- ]concept|PoC)\b", re.I)),
    ("ransomware", re.compile(r"\bransomware|extortion|leak site\b", re.I)),
    ("data_breach", re.compile(r"\b(data breach(es)?|breach (exposes|affects|impacts)|(customer|personal|patient|user) data (was |were )?(stolen|exposed|leaked)|"
                               r"(stolen|leaked|exposed) (data|records|credentials|information)|records exposed|data leak)\b", re.I)),
    ("threat_actor", re.compile(r"\b(APT ?\d+|threat actors?|state[- ]sponsored|nation[- ]state|espionage|cyber ?espionage|"
                                r"threat group|hacking group|botnet|UNC\d+|Storm-\d+)\b", re.I)),
    ("advisory", re.compile(r"\b(advisory|advisories|ICS|CISA (adds|releases|warns)|guidance|alert)\b", re.I)),
    ("vendor_update", re.compile(r"\b(Patch Tuesday|releases? (security )?update|fix(es|ed)|update now|out-of-band)\b", re.I)),
    ("malware", re.compile(r"\b(malware|trojan|backdoor|infostealer|stealer|loader|RAT|spyware|worm)\b", re.I)),
]
VENDORS = ["Microsoft", "Windows", "Exchange", "SharePoint", "Cisco", "Fortinet", "FortiOS", "FortiGate", "Ivanti", "Palo Alto",
           "PAN-OS", "Citrix", "NetScaler", "VMware", "ESXi", "Atlassian", "Confluence", "Jira", "Apache", "Oracle", "SAP",
           "Google Chrome", "Chrome", "Android", "Apple", "iOS", "macOS", "Linux", "OpenSSH", "OpenSSL", "WordPress", "Drupal",
           "Joomla", "GitLab", "Jenkins", "Grafana", "Kubernetes", "Docker", "SonicWall", "Juniper", "F5", "BIG-IP", "Zyxel",
           "QNAP", "Synology", "MOVEit", "Veeam", "SolarWinds", "Zimbra", "Roundcube", "PHP", "nginx", "Tomcat", "IIS",
           "Exim", "Postfix", "Okta", "Salesforce", "AWS", "Azure", "Cloudflare", "Ubiquiti", "TP-Link", "D-Link"]


def clean(s: str | None, n: int = 600) -> str:
    s = html.unescape(_TAG.sub(" ", s or ""))
    return _WS.sub(" ", s).strip()[:n]


def title_key(title: str) -> str:
    words = [w for w in re.findall(r"[a-z0-9]+", title.lower()) if w not in STOP]
    return hashlib.sha256(" ".join(sorted(set(words))).encode()).hexdigest()


def title_tokens(title: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]+", title.lower()) if w not in STOP and len(w) > 2}


def similar_titles(a: str, b: str) -> bool:
    ta, tb = title_tokens(a), title_tokens(b)
    if not ta or not tb:
        return False
    return len(ta & tb) / len(ta | tb) >= 0.6


def _date(v: str | None) -> datetime | None:
    if not v:
        return None
    try:
        d = parsedate_to_datetime(v)
    except (TypeError, ValueError):
        d = _ts(v)
    if d is None:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def parse_feed(xml: bytes, source: str) -> list[dict]:
    """RSS 2.0 or Atom; defusedxml rejects entity-expansion and external-entity payloads."""
    root = ET.fromstring(xml)
    items = []
    atom = "{http://www.w3.org/2005/Atom}"
    for it in root.iter("item"):
        items.append({"title": it.findtext("title"), "url": (it.findtext("link") or "").strip(),
                      "summary": it.findtext("description"), "published": _date(it.findtext("pubDate") or it.findtext("{http://purl.org/dc/elements/1.1/}date"))})
    for it in root.iter(f"{atom}entry"):
        link = next((l.get("href") for l in it.findall(f"{atom}link") if l.get("rel", "alternate") == "alternate"), None)
        items.append({"title": it.findtext(f"{atom}title"), "url": (link or "").strip(),
                      "summary": it.findtext(f"{atom}summary") or it.findtext(f"{atom}content"),
                      "published": _date(it.findtext(f"{atom}published") or it.findtext(f"{atom}updated"))})
    out = []
    for i in items:
        title = clean(i["title"], 500)
        if not title or not i["url"].startswith(("https://", "http://")):
            continue
        out.append({"source": source, "title": title, "url": i["url"][:1000], "summary": clean(i["summary"], 700) or None,
                    "published": i["published"] or _now()})
    return out


def classify(title: str, summary: str | None, *, actors: list[tuple[str, re.Pattern]], kev: set[str], source: str | None = None) -> dict:
    blob = f"{title} {summary or ''}"
    cats = [c for c, rx in CATEGORY_RULES if rx.search(blob)]
    if source and source.startswith("CISA") and "advisory" not in cats:
        cats.insert(0, "advisory")
    cats = cats or ["general"]
    cves = sorted({c.upper() for c in CVE_RE.findall(blob)})
    techs = sorted({v for v in VENDORS if re.search(rf"(?<![A-Za-z0-9]){re.escape(v)}(?![A-Za-z0-9])", blob)})
    found = [name for name, rx in actors if rx.search(blob)]
    acts = sorted({n.lower(): n for n in sorted(found, key=lambda x: (not x.islower(), x))}.values())
    sev = 0
    if any(c in kev for c in cves):
        sev += 40
    if re.search(r"zero[- ]day|0-day|actively exploited|in the wild|under attack", blob, re.I):
        sev += 30
    if re.search(r"\bcritical\b|CVSS (score )?(of )?(9|10)", blob, re.I):
        sev += 20
    if "ransomware" in cats:
        sev += 15
    if "data_breach" in cats:
        sev += 10
    if cves:
        sev += 5
    return {"categories": cats, "cve_ids": cves[:20], "technologies": techs[:15], "actors": acts[:10], "severity": min(100, sev)}


COMMON_WORDS = {"play", "hunters", "everest", "monti", "cactus", "trigona", "rhysida", "money", "space", "dragon", "lynx", "apos",
                "nova", "safepay", "kairos", "devman", "gunra", "sarcoma", "interlock", "termite", "orca", "chaos", "embargo",
                "fog", "frag", "killsec", "lamashtu", "nitrogen", "medusa", "akira", "qilin", "babuk", "clop", "conti", "quantum", "storm", "payload", "phoenix", "titan", "venus", "mars", "zeus", "omega", "alpha", "nemesis", "atlas", "matrix", "eclipse", "spectre", "ghost", "shadow", "cloak", "vice", "rook", "crypto", "data", "dark", "black", "royal", "trinity", "inception", "pandora", "underground", "arcus", "hive"}


def actor_patterns() -> list[tuple[str, re.Pattern]]:
    """Ransomware group and ATT&CK group names to look for in news. Names that are ordinary words
    only count when followed by 'ransomware'/'gang'/'group' to avoid false matches."""
    out: dict[str, re.Pattern] = {}
    with system_tx() as db:
        for g in db.scalars(select(RwGroup)).all():
            names = [g.name, *g.altnames]
            for n in names:
                n = n.strip()
                if len(n) < 4 or not re.search(r"[a-z]", n, re.I):
                    continue
                # A bare name only counts for well-known families (mapped to ATT&CK ransomware) that are not
                # ordinary words; any other name needs context ("Payload ransomware", "Storm gang").
                standalone = bool(g.attack_ids) and n.lower() not in COMMON_WORDS and len(n) >= 5
                if standalone:
                    out.setdefault(n, re.compile(rf"\b{re.escape(n)}\b", re.I))
                else:
                    out[n] = re.compile(rf"\b{re.escape(n)}\s+(ransomware|gang|group|operation|extortion)", re.I)
        for a in db.scalars(select(AttackGroup).where(AttackGroup.kind == "group")).all():
            for n in [a.name, *a.aliases]:
                if len(n) >= 4 and n[0].isupper():
                    out.setdefault(n, re.compile(rf"(?<![A-Za-z0-9]){re.escape(n)}(?![A-Za-z0-9])"))
    return list(out.items())


def store_news(items: list[dict], *, actors: list[tuple[str, re.Pattern]], kev: set[str]) -> int:
    new = 0
    with system_tx() as db:
        recent = db.execute(select(NewsItem.id, NewsItem.title, NewsItem.url, NewsItem.also_reported, NewsItem.title_key)
                            .where(NewsItem.published > _now() - timedelta(days=4))).all()
        recent = [list(r) for r in recent]
        for it in sorted(items, key=lambda x: x["published"]):
            if db.scalar(select(NewsItem.id).where(NewsItem.url == it["url"])):
                continue
            key = title_key(it["title"])
            dup = next((r for r in recent if r[4] == key or similar_titles(r[1], it["title"])), None)
            if dup is not None:
                also = list(dup[3] or [])
                if all(a.get("url") != it["url"] for a in also):
                    also.append({"source": it["source"], "url": it["url"]})
                    db.execute(text("UPDATE news_items SET also_reported = CAST(:a AS jsonb) WHERE id = :i"),
                               {"a": json.dumps(also[:10]), "i": dup[0]})
                    dup[3] = also
                continue
            c = classify(it["title"], it["summary"], actors=actors, kev=kev, source=it["source"])
            row = NewsItem(url=it["url"], title_key=key, source=it["source"], title=it["title"], summary=it["summary"],
                           published=min(it["published"], _now()), **c)
            db.add(row)
            db.flush()
            recent.append([row.id, row.title, row.url, [], key])
            new += 1
        db.execute(delete(NewsItem).where(NewsItem.published < _now() - timedelta(days=180)))
    return new


def sync_news(client: httpx.Client) -> int:
    actors = actor_patterns()
    with system_tx() as db:
        kev = set(db.scalars(text("SELECT cve_id FROM kev")).all())
    total, errors = 0, []
    for source, url in NEWS_SOURCES:
        try:
            r = client.get(url, timeout=40)
            r.raise_for_status()
            total += store_news(parse_feed(r.content, source), actors=actors, kev=kev)
        except Exception as exc:  # noqa: BLE001 - one broken source must not stop the others
            log.warning("news source %s failed: %s", source, exc)
            errors.append(f"{source}: {type(exc).__name__}")
    # re-classify the last two weeks so KEV additions and new actor names are reflected on recent stories
    with system_tx() as db:
        for n in db.scalars(select(NewsItem).where(NewsItem.published > _now() - timedelta(days=14))).all():
            c = classify(n.title, n.summary, actors=actors, kev=kev, source=n.source)
            n.categories, n.cve_ids, n.actors, n.technologies, n.severity = (c["categories"], c["cve_ids"], c["actors"],
                                                                             c["technologies"], c["severity"])
    if errors and len(errors) == len(NEWS_SOURCES):
        raise RuntimeError("all news sources failed: " + "; ".join(errors))
    if errors:
        _feed_update("news", cursor={"last_errors": errors})
    else:
        _feed_update("news", cursor={})
    return total


# ------------------------------------------------------------------ orchestration
def due(name: str, hours: float) -> bool:
    from ..intel.feeds import due as _due

    return _due(name, hours)


def sync_threat(force: bool = False) -> list[dict]:
    results = []
    if force or due("mitre_attack", 24 * 7):
        results.append(run_feed("mitre_attack", sync_attack))
    if force or due("ransomware_live", 1):
        results.append(run_feed("ransomware_live", sync_ransomware))
    if force or due("openphish", 1):
        results.append(run_feed("openphish", sync_openphish))
    if force or due("news", 0.5):
        results.append(run_feed("news", sync_news))
    return results


FEED_COUNTS = {
    "ransomware_live": "SELECT count(*) FROM rw_victims", "mitre_attack": "SELECT count(*) FROM attack_groups",
    "openphish": "SELECT count(*) FROM phish_feed", "news": "SELECT count(*) FROM news_items",
}
