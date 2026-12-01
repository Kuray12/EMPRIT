"""Public vulnerability intelligence feeds.

* CISA KEV    — full catalogue JSON, daily.
* FIRST EPSS  — full daily scores (CSV.gz), loaded with COPY.
* NVD CVE 2.0 — (a) every CVE in KEV (hasKev), (b) incremental by lastModified since the previous run,
                (c) per product found in tenant software inventories (virtualMatchString). Honours the
                NVD public rate limit (5 requests / 30 s without an API key, 50 with EMPRIT_NVD_API_KEY).
* GitHub Advisory Database — optional (EMPRIT_GITHUB_TOKEN); enrichment only.

All writes go to global intelligence tables in system scope. Failures are recorded on the feed row;
existing data is kept.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import time
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

import httpx
from sqlalchemy import delete, select, text
from sqlalchemy.dialects.postgresql import insert

from ..config import get_settings
from ..db import system_tx
from ..models.intel import Cve, CveProduct, Ghsa, IntelFeed, IntelProductSync, Kev

log = logging.getLogger("emprit.intel")
UA = "EMPRIT-intel/0.3"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URLS = ["https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", "https://epss.cyentia.com/epss_scores-current.csv.gz"]
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _feed_update(name: str, **values) -> None:
    with system_tx() as db:
        f = db.get(IntelFeed, name)
        for k, v in values.items():
            setattr(f, k, v)


def _feed(name: str) -> IntelFeed:
    with system_tx() as db:
        f = db.get(IntelFeed, name)
        db.expunge(f)
        return f


# ------------------------------------------------------------------ CISA KEV
def parse_kev(doc: dict) -> list[dict]:
    out = []
    for v in doc.get("vulnerabilities", []):
        def d(x):
            try:
                return date.fromisoformat(x) if x else None
            except ValueError:
                return None
        out.append({"cve_id": v["cveID"], "vendor_project": v.get("vendorProject"), "product": v.get("product"),
                    "name": v.get("vulnerabilityName"), "date_added": d(v.get("dateAdded")), "due_date": d(v.get("dueDate")),
                    "required_action": v.get("requiredAction"), "ransomware_use": v.get("knownRansomwareCampaignUse"),
                    "notes": v.get("notes")})
    return out


def sync_kev(client: httpx.Client) -> int:
    r = client.get(KEV_URL)
    r.raise_for_status()
    rows = parse_kev(r.json())
    if len(rows) < 100:
        raise RuntimeError(f"KEV catalogue unexpectedly small ({len(rows)} entries); keeping existing data")
    with system_tx() as db:
        db.execute(delete(Kev))
        db.execute(insert(Kev), rows)
    return len(rows)


# ------------------------------------------------------------------ EPSS
def parse_epss(raw_gz: bytes) -> tuple[date, list[tuple[str, str, str]]]:
    text_ = gzip.decompress(raw_gz).decode()
    lines = text_.splitlines()
    as_of = _now().date()
    if lines and lines[0].startswith("#"):
        for part in lines[0].lstrip("#").split(","):
            k, _, v = part.partition(":")
            if k.strip() == "score_date":
                as_of = date.fromisoformat(v.strip()[:10])
        lines = lines[1:]
    reader = csv.DictReader(lines)
    rows = [(r["cve"], r["epss"], r["percentile"]) for r in reader if r.get("cve", "").startswith("CVE-")]
    return as_of, rows


def sync_epss(client: httpx.Client) -> int:
    last_err: Exception | None = None
    for url in EPSS_URLS:
        try:
            r = client.get(url)
            r.raise_for_status()
            as_of, rows = parse_epss(r.content)
            break
        except (httpx.HTTPError, OSError, ValueError) as exc:
            last_err = exc
    else:
        raise RuntimeError(f"EPSS download failed: {last_err}")
    if len(rows) < 1000:
        raise RuntimeError("EPSS file unexpectedly small; keeping existing data")
    with system_tx() as db:
        conn = db.connection().connection.driver_connection  # psycopg connection inside this transaction
        with conn.cursor() as cur:
            cur.execute("CREATE TEMP TABLE epss_stage (cve_id text, score numeric, percentile numeric) ON COMMIT DROP")
            with cur.copy("COPY epss_stage (cve_id, score, percentile) FROM STDIN") as cp:
                for row in rows:
                    cp.write_row(row)
            cur.execute("DELETE FROM epss")
            cur.execute("INSERT INTO epss (cve_id, score, percentile, as_of) SELECT cve_id, score, percentile, %s FROM epss_stage "
                        "ON CONFLICT (cve_id) DO NOTHING", (as_of,))
    return len(rows)


# ------------------------------------------------------------------ NVD
def _metric(m: dict) -> tuple[str | None, Decimal | None, str | None, str | None]:
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        items = m.get(key) or []
        if not items:
            continue
        primary = next((i for i in items if i.get("type") == "Primary"), items[0])
        d = primary.get("cvssData", {})
        sev = d.get("baseSeverity") or primary.get("baseSeverity")
        score = d.get("baseScore")
        return ver, Decimal(str(score)) if score is not None else None, (sev or "").upper() or None, d.get("vectorString")
    return None, None, None, None


def parse_nvd_cve(item: dict) -> tuple[dict, list[dict]]:
    c = item["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), None)
    ver, score, sev, vector = _metric(c.get("metrics", {}))
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", []) if d.get("value", "").startswith("CWE-")})
    refs = [{"url": r.get("url"), "tags": r.get("tags", [])} for r in c.get("references", [])][:60]

    def ts(x):
        return datetime.fromisoformat(x).replace(tzinfo=timezone.utc) if x else None

    cve = {"id": c["id"], "published": ts(c.get("published")), "last_modified": ts(c.get("lastModified")),
           "description": desc, "cvss_version": ver, "cvss_score": score, "cvss_severity": sev, "cvss_vector": vector,
           "cwe": cwes[:10], "references": refs, "vuln_status": c.get("vulnStatus"), "source": "nvd"}
    products = []
    for conf in c.get("configurations", []):
        if (conf.get("operator") or "OR").upper() == "AND":
            continue  # platform-conditional configurations (e.g. firmware on specific hardware) are not flattened
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parts = m["criteria"].split(":")
                if len(parts) < 6:
                    continue
                products.append({"cve_id": c["id"], "part": parts[2], "vendor": parts[3][:120], "product": parts[4][:160],
                                 "version": parts[5][:80], "version_start_including": m.get("versionStartIncluding"),
                                 "version_start_excluding": m.get("versionStartExcluding"),
                                 "version_end_including": m.get("versionEndIncluding"),
                                 "version_end_excluding": m.get("versionEndExcluding"), "criteria": m["criteria"][:400]})
    return cve, products


def store_cves(items: list[dict]) -> int:
    if not items:
        return 0
    parsed = [parse_nvd_cve(i) for i in items]
    with system_tx() as db:
        for cve, products in parsed:
            stmt = insert(Cve).values(**cve)
            db.execute(stmt.on_conflict_do_update(index_elements=["id"], set_={
                c.name: stmt.excluded[c.name] for c in Cve.__table__.columns if c.name not in ("id",)}))
            db.execute(delete(CveProduct).where(CveProduct.cve_id == cve["id"]))
            if products:
                db.execute(insert(CveProduct), products)
    return len(parsed)


class Nvd:
    def __init__(self, client: httpx.Client) -> None:
        self.client = client
        key = get_settings().nvd_api_key
        self.headers = {"apiKey": key} if key else {}
        self.delay = 0.8 if key else 6.5
        self._last = 0.0

    def _get(self, params: dict) -> dict:
        for attempt in range(4):
            wait = self.delay - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            r = self.client.get(NVD_URL, params=params, headers=self.headers, timeout=60)
            if r.status_code in (403, 429, 503):
                time.sleep(10 * (attempt + 1))
                continue
            r.raise_for_status()
            return r.json()
        raise RuntimeError(f"NVD rate limited or unavailable (HTTP {r.status_code})")

    def fetch(self, params: dict, limit: int = 20000) -> list[dict]:
        out, start = [], 0
        while True:
            doc = self._get({**params, "startIndex": start, "resultsPerPage": 2000})
            items = doc.get("vulnerabilities", [])
            out += items
            start += len(items)
            if not items or start >= doc.get("totalResults", 0) or len(out) >= limit:
                return out


def sync_nvd(client: httpx.Client, *, products: list[tuple[str, str]] | None = None, max_products: int = 25) -> int:
    nvd = Nvd(client)
    feed = _feed("nvd")
    cursor = dict(feed.cursor or {})
    now = _now()
    total = 0
    # (a) CVEs listed in KEV — daily
    if not cursor.get("kev_at") or now - datetime.fromisoformat(cursor["kev_at"]) > timedelta(hours=24):
        total += store_cves(nvd.fetch({"hasKev": ""}))
        cursor["kev_at"] = now.isoformat()
    # (b) incremental by last-modified (max 120-day window per NVD rules; first run takes 7 days)
    since = datetime.fromisoformat(cursor["modified_at"]) if cursor.get("modified_at") else now - timedelta(days=7)
    since = max(since, now - timedelta(days=119))
    total += store_cves(nvd.fetch({"lastModStartDate": since.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                                   "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000Z")}))
    cursor["modified_at"] = now.isoformat()
    # (c) products present in tenant inventories
    total += sync_products(nvd, products, max_products=max_products)
    _feed_update("nvd", cursor=cursor)
    return total


def pending_products(limit: int = 25) -> list[tuple[str, str]]:
    with system_tx() as db:
        rows = db.execute(text(
            "SELECT DISTINCT s.vendor, s.product FROM software s LEFT JOIN intel_product_sync p "
            "ON p.vendor = s.vendor AND p.product = s.product "
            "WHERE s.status = 'active' AND (p.synced_at IS NULL OR p.synced_at < now() - interval '7 days') LIMIT :n"), {"n": limit}).all()
    return [(r[0], r[1]) for r in rows]


def sync_products(nvd: Nvd, products: list[tuple[str, str]] | None = None, *, max_products: int = 25) -> int:
    from .products import CATALOG

    wanted = products if products is not None else pending_products(max_products)
    total = 0
    for vendor, product in wanted[:max_products]:
        aliases = next((p.cpes for p in CATALOG.values() if (vendor, product) in p.cpes), ((vendor, product),))
        count = 0
        for v, p in aliases:
            items = nvd.fetch({"virtualMatchString": f"cpe:2.3:*:{v}:{p}"}, limit=5000)
            count += store_cves(items)
        with system_tx() as db:
            stmt = insert(IntelProductSync).values(vendor=vendor, product=product, synced_at=_now(), cve_count=count)
            db.execute(stmt.on_conflict_do_update(index_elements=["vendor", "product"],
                                                  set_={"synced_at": stmt.excluded.synced_at, "cve_count": stmt.excluded.cve_count}))
        total += count
    return total


def fetch_cve(cve_id: str) -> bool:
    """Fetch a single CVE on demand (e.g. confirmed by a Nuclei template but not yet in the database)."""
    with httpx.Client(headers={"User-Agent": UA}, timeout=60) as client:
        items = Nvd(client).fetch({"cveId": cve_id}, limit=1)
    return store_cves(items) > 0


# ------------------------------------------------------------------ GHSA (optional)
def sync_ghsa(client: httpx.Client) -> int:
    token = get_settings().github_token
    if not token:
        raise LookupError("not configured")
    feed = _feed("ghsa")
    since = (feed.cursor or {}).get("updated_at") or (_now() - timedelta(days=30)).strftime("%Y-%m-%d")
    url = f"https://api.github.com/advisories?type=reviewed&per_page=100&updated=>{since}"
    rows: list[dict] = []
    for _ in range(20):
        r = client.get(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"})
        r.raise_for_status()
        for a in r.json():
            vulns = a.get("vulnerabilities") or [{}]
            v = vulns[0]
            rows.append({"id": a["ghsa_id"], "cve_id": a.get("cve_id"), "summary": (a.get("summary") or "")[:2000],
                         "severity": a.get("severity"), "ecosystem": (v.get("package") or {}).get("ecosystem"),
                         "package": (v.get("package") or {}).get("name"), "vulnerable_range": v.get("vulnerable_version_range"),
                         "patched": v.get("first_patched_version"), "url": a.get("html_url"),
                         "published": datetime.fromisoformat(a["published_at"].replace("Z", "+00:00")) if a.get("published_at") else None})
        nxt = r.links.get("next", {}).get("url")
        if not nxt:
            break
        url = nxt
    with system_tx() as db:
        for row in rows:
            stmt = insert(Ghsa).values(**row)
            db.execute(stmt.on_conflict_do_update(index_elements=["id"], set_={k: stmt.excluded[k] for k in row if k != "id"}))
    _feed_update("ghsa", cursor={"updated_at": _now().strftime("%Y-%m-%d")})
    return len(rows)


# ------------------------------------------------------------------ orchestration
def _history(name: str, status: str, detail: str | None) -> None:
    from ..models.ops import UpdateEvent

    with system_tx() as db:
        db.add(UpdateEvent(category="intel", component=name, action="sync", status=status, detail=(detail or "")[:500] or None))


def run_feed(name: str, fn) -> dict:
    _feed_update(name, status="running", last_attempt=_now())
    try:
        with httpx.Client(headers={"User-Agent": UA}, timeout=120, follow_redirects=True) as client:
            n = fn(client)
        _feed_update(name, status="ok", last_success=_now(), records=n, detail=None)
        _history(name, "ok", f"{n} records")
        return {"feed": name, "status": "ok", "records": n}
    except LookupError:
        _feed_update(name, status="disabled", detail="Not configured (optional).")
        return {"feed": name, "status": "disabled"}
    except Exception as exc:  # noqa: BLE001 - recorded, existing data kept
        log.exception("feed %s failed", name)
        _feed_update(name, status="error", detail=f"{type(exc).__name__}: {str(exc)[:300]}")
        _history(name, "failed", f"{type(exc).__name__}: {str(exc)[:300]}")
        return {"feed": name, "status": "error"}


def interval(name: str, default: float) -> float:
    """Refresh interval in hours (platform setting ``intel_intervals``)."""
    with system_tx() as db:
        v = db.scalar(text("SELECT value FROM platform_settings WHERE key = 'intel_intervals'"))
    try:
        return max(0.25, float((v or {}).get(name, default)))
    except (TypeError, ValueError):
        return default


def due(name: str, hours: float) -> bool:
    f = _feed(name)
    hours = interval(name, hours)
    return f.status != "running" and (f.last_success is None or _now() - f.last_success > timedelta(hours=hours))


def sync_all(force: bool = False) -> list[dict]:
    results = []
    if force or due("cisa_kev", 20):
        results.append(run_feed("cisa_kev", sync_kev))
    if force or due("epss", 20):
        results.append(run_feed("epss", sync_epss))
    if force or due("nvd", 1):
        results.append(run_feed("nvd", sync_nvd))
    if force or due("ghsa", 20):
        results.append(run_feed("ghsa", sync_ghsa))
    return results


def feeds_status() -> list[dict]:
    with system_tx() as db:
        rows = db.scalars(select(IntelFeed).order_by(IntelFeed.name)).all()
        counts = {
            "nvd": db.scalar(text("SELECT count(*) FROM cves")), "cisa_kev": db.scalar(text("SELECT count(*) FROM kev")),
            "epss": db.scalar(text("SELECT count(*) FROM epss")), "ghsa": db.scalar(text("SELECT count(*) FROM ghsa")),
        }
        from ..threat.feeds import FEED_COUNTS

        counts |= {k: db.scalar(text(q)) for k, q in FEED_COUNTS.items()}
        return [{"name": f.name, "status": f.status, "last_success": f.last_success.isoformat() if f.last_success else None,
                 "last_attempt": f.last_attempt.isoformat() if f.last_attempt else None, "detail": f.detail,
                 "records_last_run": f.records, "records_total": counts.get(f.name)} for f in rows]


def dumps(x) -> str:
    return json.dumps(x, default=str)


__all__ = ["sync_all", "feeds_status", "fetch_cve", "parse_kev", "parse_epss", "parse_nvd_cve", "store_cves", "io"]
