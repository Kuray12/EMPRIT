"""Ransomware intelligence correlated with an organization's profile and exposure.

Principle (spec §9): targeting of an industry or country is context, never evidence of compromise.
Only a leak-site claim naming the organization (by domain or exact name) creates a finding, and that
finding is a *claim to verify*, not a confirmed incident.
"""
from __future__ import annotations

import re
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, or_, select, text

from ..db import scoped_tx, system_tx
from ..models import Tenant
from ..models.asm import Finding, ScopeTarget
from ..models.threat import RwVictim, TenantThreatProfile
from ..scanning.checks import Observation
from ..scanning.findings_engine import ACTIVE, apply_observations

SECTOR_HINTS: list[tuple[str, tuple[str, ...]]] = [
    ("Financial Services", ("bank", "finan", "insur", "fintech", "payment", "capital", "invest", "credit", "asuransi", "keuangan")),
    ("Healthcare", ("health", "hospital", "clinic", "medic", "pharma", "rumah sakit", "kesehatan")),
    ("Technology", ("tech", "software", "it ", "it-", "information technology", "cyber", "saas", "cloud", "teknologi", "testing")),
    ("Manufacturing", ("manufact", "industr", "factory", "pabrik", "automotive", "chemical")),
    ("Government & Defense", ("government", "public sector", "defen", "ministry", "pemerintah", "kementerian", "military")),
    ("Education", ("educat", "school", "universit", "college", "pendidikan", "academ")),
    ("Retail & E-Commerce", ("retail", "e-commerce", "ecommerce", "shop", "store", "commerce")),
    ("Energy & Utilities", ("energy", "oil", "gas", "utilit", "power", "electric", "mining", "energi")),
    ("Transportation & Logistics", ("transport", "logist", "shipping", "aviation", "airline", "port")),
    ("Telecommunication", ("telecom", "telco", "isp", "network operator")),
    ("Construction", ("construct", "engineering", "real estate", "property", "konstruksi")),
    ("Hospitality and Tourism", ("hotel", "hospitality", "tourism", "travel", "restaurant")),
    ("Professional Services", ("consult", "legal", "law", "accounting", "audit", "professional")),
]
DISCLAIMER = ("Ransomware activity against an industry or country is context for prioritisation. It does not mean your "
              "organization is compromised.")


def guess_sector(industry: str | None) -> str | None:
    s = f" {(industry or '').lower()} "
    for sector, hints in SECTOR_HINTS:
        if any(h in s for h in hints):
            return sector
    return None


def profile_of(db, tenant: Tenant) -> dict:
    p = db.get(TenantThreatProfile, tenant.id)
    sector = (p.sector if p and p.sector else None) or guess_sector(tenant.industry)
    countries = (p.countries if p and p.countries else None) or ([tenant.country] if tenant.country else [])
    return {"sector": sector, "sector_source": "profile" if p and p.sector else ("industry" if sector else None),
            "countries": countries, "brand_keywords": p.brand_keywords if p else [], "brand_monitoring": p.brand_monitoring if p else True}


def norm_name(s: str) -> str:
    s = re.sub(r"\b(pt|tbk|inc|ltd|llc|gmbh|corp|corporation|company|co|plc|limited|sa|ag|bv|persero)\b\.?", " ", s.lower())
    return re.sub(r"[^a-z0-9]", "", s)


def own_domains(db) -> set[str]:
    # Verified domains only (claims_for also matches their subdomains). registrable() is a two-label
    # heuristic that returns the public suffix itself for many real suffixes (gob.mx, desa.id, ne.jp),
    # which would match unrelated organizations' claims.
    vals = db.scalars(select(ScopeTarget.value).where(ScopeTarget.kind == "domain", ScopeTarget.status == "verified")).all()
    return {v.lower() for v in vals}


def claims_for(db, tenant: Tenant) -> list[tuple[RwVictim, str]]:
    """Leak-site claims that name this organization: domain match (firm) or exact normalised name (tentative)."""
    doms = own_domains(db)
    out: list[tuple[RwVictim, str]] = []
    seen: set[int] = set()
    if doms:
        conds = [func.lower(RwVictim.domain) == d for d in doms] + [func.lower(RwVictim.domain).like(f"%.{d}") for d in doms]
        for v in db.scalars(select(RwVictim).where(or_(*conds))).all():
            out.append((v, "domain"))
            seen.add(v.id)
        for d in doms:
            for v in db.scalars(select(RwVictim).where(func.lower(RwVictim.victim).contains(d))).all():
                if v.id not in seen:
                    out.append((v, "domain_in_name"))
                    seen.add(v.id)
    key = norm_name(tenant.name)
    if len(key) >= 5:
        for v in db.scalars(select(RwVictim).where(func.lower(RwVictim.victim).contains(tenant.name.lower()[:40]))).all():
            if v.id not in seen and norm_name(v.victim) == key:
                out.append((v, "name"))
                seen.add(v.id)
    return out


def claim_observation(v: RwVictim, basis: str) -> Observation:
    confidence = "firm" if basis == "domain" else "tentative"
    when = (v.attack_date or v.discovered)
    meta = {
        "title": f"Organization named in a ransomware leak-site claim ({v.group_name})"[:300], "category": "ransomware",
        "severity": "critical", "confidence": confidence, "risk_score": 90 if basis == "domain" else 70,
        "source_engine": "ransomware.live",
        "details": {"group": v.group_name, "victim": v.victim, "victim_domain": v.domain, "claimed_at": when.isoformat() if when else None,
                    "sector": v.sector, "country": v.country, "match_basis": basis, "source_url": v.source_url,
                    "summary": (v.description or "")[:300] or None,
                    "note": "A leak-site post is the criminal group's claim. It must be verified by incident response; it is not proof of compromise."},
    }
    ev = {"group": v.group_name, "victim": v.victim, "victim_domain": v.domain, "claimed_at": when.isoformat() if when else None,
          "match_basis": basis, "source": "ransomware.live", "source_url": v.source_url}
    return Observation("ransomware.leak_site_claim", "domain", v.domain or v.victim, f"{v.group_name}:{v.victim}"[:1000], "fail", ev,
                       "intel", meta=meta)


def match_tenant_claims() -> int:
    created = 0
    with system_tx() as db:
        tenants = db.scalars(select(Tenant).where(Tenant.status == "active")).all()
        for t in tenants:
            db.expunge(t)
    for t in tenants:
        with scoped_tx("tenant", t.id) as db:
            obs = [claim_observation(v, basis) for v, basis in claims_for(db, t)]
            if obs:
                created += apply_observations(db, t.id, None, obs, {}, source_engine="ransomware.live")["new"]
    return created


def overview(db, tenant: Tenant | None, *, days: int = 90) -> dict:
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    prof = profile_of(db, tenant) if tenant else {"sector": None, "countries": []}
    sector, countries = prof["sector"], prof["countries"]
    total = db.scalar(select(func.count()).select_from(RwVictim).where(RwVictim.discovered >= since)) or 0
    top_all = db.execute(select(RwVictim.group_name, func.count()).where(RwVictim.discovered >= since)
                         .group_by(RwVictim.group_name).order_by(func.count().desc()).limit(10)).all()
    in_sector = []
    if sector:
        in_sector = db.execute(select(RwVictim.group_name, func.count()).where(RwVictim.discovered >= since, RwVictim.sector == sector)
                               .group_by(RwVictim.group_name).order_by(func.count().desc()).limit(8)).all()
    in_country = []
    if countries:
        in_country = db.execute(select(RwVictim.group_name, func.count()).where(RwVictim.discovered >= since, RwVictim.country.in_(countries))
                                .group_by(RwVictim.group_name).order_by(func.count().desc()).limit(8)).all()
    sector_n = db.scalar(select(func.count()).select_from(RwVictim).where(RwVictim.discovered >= since, RwVictim.sector == sector)) if sector else None
    country_n = db.scalar(select(func.count()).select_from(RwVictim).where(RwVictim.discovered >= since, RwVictim.country.in_(countries))) if countries else None
    trend = db.execute(text("""
        SELECT to_char(date_trunc('month', discovered), 'YYYY-MM') m, count(*) total,
               count(*) FILTER (WHERE sector = :s) sector, count(*) FILTER (WHERE country = ANY(:c)) country
        FROM rw_victims WHERE discovered >= date_trunc('month', now()) - interval '11 months'
        GROUP BY 1 ORDER BY 1"""), {"s": sector, "c": countries or []}).all()
    sectors = db.execute(select(RwVictim.sector, func.count()).where(RwVictim.discovered >= since, RwVictim.sector.is_not(None))
                         .group_by(RwVictim.sector).order_by(func.count().desc()).limit(12)).all()
    out = {
        "window_days": days, "disclaimer": DISCLAIMER, "profile": prof, "claims_total": total,
        "top_groups": [{"group": g, "claims": n} for g, n in top_all],
        "sector": {"name": sector, "claims": sector_n, "top_groups": [{"group": g, "claims": n} for g, n in in_sector]},
        "country": {"codes": countries, "claims": country_n, "top_groups": [{"group": g, "claims": n} for g, n in in_country]},
        "trend": [{"month": m, "total": a, "sector": b, "country": c} for m, a, b, c in trend],
        "sectors": [{"sector": s, "claims": n} for s, n in sectors],
    }
    if tenant is not None:
        out["exposure"] = exposure(db, tenant.id)
    return out


REMOTE_RULES = ("net.exposed_remote_access", "web.content.portal", "web.content.admin_interface", "net.ssh_exposed")


def exposure(db, tenant_id: uuid.UUID) -> dict:
    """Exposure that ransomware operators commonly use for initial access, from this organization's own findings."""
    remote = db.execute(select(Finding.id, Finding.title, Finding.location, Finding.severity).where(
        Finding.tenant_id == tenant_id, Finding.status.in_(ACTIVE), Finding.rule_id.in_(REMOTE_RULES))).all()
    rw_cves = db.execute(text("""
        SELECT f.id, f.cve_id, f.title, f.location, f.vuln_status FROM findings f JOIN kev k ON k.cve_id = f.cve_id
        WHERE f.tenant_id = :t AND f.status = ANY(:a) AND k.ransomware_use = 'Known'
        ORDER BY f.priority DESC NULLS LAST LIMIT 50"""), {"t": tenant_id, "a": list(ACTIVE)}).all()
    claims = db.execute(select(Finding.id, Finding.title, Finding.status, Finding.details).where(
        Finding.tenant_id == tenant_id, Finding.rule_id == "ransomware.leak_site_claim")).all()
    return {
        "remote_access": [{"finding_id": str(i), "title": t, "location": l, "severity": s} for i, t, l, s in remote],
        "ransomware_cves": [{"finding_id": str(i), "cve_id": c, "title": t, "location": l, "vuln_status": v} for i, c, t, l, v in rw_cves],
        "claims": [{"finding_id": str(i), "title": t, "status": s, "group": (d or {}).get("group"), "claimed_at": (d or {}).get("claimed_at"),
                    "match_basis": (d or {}).get("match_basis")} for i, t, s, d in claims],
    }


def group_profile(db, name: str) -> dict | None:
    from ..models.threat import AttackGroup, AttackTechnique, RwGroup

    g = db.get(RwGroup, name)
    if g is None:
        return None
    since = datetime.now(timezone.utc) - timedelta(days=365)
    victims = db.scalars(select(RwVictim).where(RwVictim.group_name == name).order_by(RwVictim.discovered.desc().nullslast()).limit(2000)).all()
    recent = [v for v in victims if v.discovered and v.discovered >= since]
    attack = db.scalars(select(AttackGroup).where(AttackGroup.id.in_(g.attack_ids or []))).all()
    tids = sorted({t for a in attack for t in a.techniques})
    techniques = db.scalars(select(AttackTechnique).where(AttackTechnique.id.in_(tids))).all() if tids else []
    months = Counter(v.discovered.strftime("%Y-%m") for v in recent if v.discovered)
    return {
        "name": g.name, "altnames": g.altnames, "description": g.description, "first_seen": g.first_seen.isoformat() if g.first_seen else None,
        "url": g.url, "tools": g.tools, "claims_12m": len(recent), "claims_total_loaded": len(victims),
        "last_claim": victims[0].discovered.isoformat() if victims and victims[0].discovered else None,
        "sectors": Counter(v.sector for v in recent if v.sector).most_common(10),
        "countries": Counter(v.country for v in recent if v.country).most_common(10),
        "monthly": sorted(months.items()),
        "attack": [{"id": a.id, "kind": a.kind, "name": a.name, "aliases": a.aliases, "url": a.url, "description": (a.description or "")[:1200]} for a in attack],
        "techniques": [{"id": t.id, "name": t.name, "tactics": t.tactics, "url": t.url} for t in sorted(techniques, key=lambda x: x.id)],
        "recent_claims": [{"victim": v.victim, "domain": v.domain, "country": v.country, "sector": v.sector,
                           "discovered": v.discovered.isoformat() if v.discovered else None, "source_url": v.source_url} for v in victims[:25]],
    }
