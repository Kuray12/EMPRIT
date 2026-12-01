"""Phase 5 API: threat profile, ransomware intelligence, brand monitoring, phishing analyzer, cyber news."""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select, text

from ... import audit, ratelimit
from ...auth.deps import actor_of, require, resolve_tenant_filter, tenant_for_write, tx
from ...auth.sessions import AuthContext
from ...models import Tenant, User
from ...models.asm import Finding
from ...models.intel import Software
from ...models.threat import (BrandDomain, BrandDomainEvent, NewsBookmark, NewsItem, PhishAnalysis, RwGroup, RwVictim,
                             TenantThreatProfile)
from ...permissions import P, has_permission
from ...scanning.findings_engine import ACTIVE
from ...threat import brand as brand_mod
from ...threat import phishing, ransomware

router = APIRouter(prefix="/api/v1", tags=["threat"])
BRAND_RUN_KEY = "emprit:brand:requested"


def _nf(what: str = "Not found.") -> HTTPException:
    return HTTPException(404, detail={"code": "not_found", "message": what})


# ------------------------------------------------------------------ threat profile
class ProfileIn(BaseModel):
    sector: str | None = Field(default=None, max_length=80)
    countries: list[str] = Field(default_factory=list, max_length=10)
    brand_keywords: list[str] = Field(default_factory=list, max_length=10)
    brand_monitoring: bool = True


@router.get("/threat/profile")
def get_profile(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        t = db.get(Tenant, tid)
        if t is None:
            raise _nf("Organization not found.")
        prof = ransomware.profile_of(db, t)
        row = db.get(TenantThreatProfile, tid)
        labels, _ = brand_mod.tenant_brand_inputs(db, tid)
        sectors = [s for s, in db.execute(select(RwVictim.sector).where(RwVictim.sector.is_not(None)).group_by(RwVictim.sector)
                                          .order_by(func.count().desc()).limit(40)).all()]
        return {**prof, "brand_labels": labels, "sectors_available": sectors,
                "last_brand_run": row.last_brand_run.isoformat() if row and row.last_brand_run else None,
                "brand_run_detail": row.brand_run_detail if row else None}


@router.put("/threat/profile")
def put_profile(body: ProfileIn, request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.SCOPE_MANAGE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    kws = [k for k in dict.fromkeys(re.sub(r"[^a-z0-9-]", "", k.lower()) for k in body.brand_keywords) if len(k) >= 4]
    countries = [c.upper() for c in body.countries if re.fullmatch(r"[A-Za-z]{2}", c)]
    with tx(ctx) as db:
        row = db.get(TenantThreatProfile, tid, with_for_update=True)
        before = {"sector": row.sector, "countries": row.countries, "brand_keywords": row.brand_keywords, "brand_monitoring": row.brand_monitoring} if row else None
        if row is None:
            row = TenantThreatProfile(tenant_id=tid)
            db.add(row)
        row.sector, row.countries, row.brand_keywords, row.brand_monitoring = body.sector or None, countries, kws, body.brand_monitoring
        row.updated_by = ctx.user_id
        after = {"sector": row.sector, "countries": countries, "brand_keywords": kws, "brand_monitoring": body.brand_monitoring}
        audit.record(db, actor_of(ctx, request), "threat.profile_updated", tenant_id=tid, target_type="threat_profile", target_id=tid,
                     before=before, after=after)
        return after


# ------------------------------------------------------------------ ransomware
def _tenant_or_none(db, ctx: AuthContext, tf: uuid.UUID | None) -> Tenant | None:
    tid = tf or ctx.tenant_id
    return db.get(Tenant, tid) if tid else None


@router.get("/ransomware/overview")
def rw_overview(request: Request, tenant_id: uuid.UUID | None = None, days: int = Query(default=90, ge=7, le=365),
                ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        return ransomware.overview(db, _tenant_or_none(db, ctx, tf), days=days)


@router.get("/ransomware/groups")
def rw_groups(q: str | None = Query(default=None, max_length=80), days: int = Query(default=90, ge=7, le=365),
              limit: int = Query(default=100, ge=1, le=500), ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    since = datetime.now(timezone.utc) - timedelta(days=days)
    with tx(ctx) as db:
        counts = select(RwVictim.group_name.label("g"), func.count().label("n"), func.max(RwVictim.discovered).label("last")) \
            .where(RwVictim.discovered >= since).group_by(RwVictim.group_name).subquery()
        stmt = select(RwGroup, counts.c.n, counts.c.last).outerjoin(counts, counts.c.g == RwGroup.name)
        if q:
            stmt = stmt.where(or_(RwGroup.name.ilike(f"%{q}%"), func.array_to_string(RwGroup.altnames, " ").ilike(f"%{q}%")))
        rows = db.execute(stmt.order_by(func.coalesce(counts.c.n, 0).desc(), RwGroup.name).limit(limit)).all()
        total = db.scalar(select(func.count()).select_from(RwGroup)) or 0
        return {"total": total, "window_days": days, "items": [
            {"name": g.name, "altnames": g.altnames, "claims": n or 0, "last_claim": last.isoformat() if last else None,
             "first_seen": g.first_seen.isoformat() if g.first_seen else None, "attack_mapped": bool(g.attack_ids),
             "description": (g.description or "")[:240] or None} for g, n, last in rows]}


@router.get("/ransomware/groups/{name}")
def rw_group(name: str, ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    with tx(ctx) as db:
        p = ransomware.group_profile(db, name)
        if p is None:
            raise _nf("Group not found.")
        return p


@router.get("/ransomware/claims")
def rw_claims(q: str | None = Query(default=None, max_length=120), group: str | None = Query(default=None, max_length=120),
              sector: str | None = Query(default=None, max_length=80), country: str | None = Query(default=None, max_length=2),
              days: int = Query(default=30, ge=1, le=365), limit: int = Query(default=100, ge=1, le=300),
              ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    since = datetime.now(timezone.utc) - timedelta(days=days)
    with tx(ctx) as db:
        w = [RwVictim.discovered >= since]
        if q:
            w.append(or_(RwVictim.victim.ilike(f"%{q}%"), RwVictim.domain.ilike(f"%{q}%")))
        if group:
            w.append(RwVictim.group_name == group)
        if sector:
            w.append(RwVictim.sector == sector)
        if country:
            w.append(RwVictim.country == country.upper())
        total = db.scalar(select(func.count()).select_from(RwVictim).where(*w)) or 0
        rows = db.scalars(select(RwVictim).where(*w).order_by(RwVictim.discovered.desc()).limit(limit)).all()
        return {"total": total, "items": [{"group": v.group_name, "victim": v.victim, "domain": v.domain, "country": v.country,
                                           "sector": v.sector, "claimed_at": (v.attack_date or v.discovered).isoformat() if (v.attack_date or v.discovered) else None,
                                           "discovered": v.discovered.isoformat() if v.discovered else None, "source_url": v.source_url}
                                          for v in rows],
                "note": "Claims published by ransomware groups on leak sites, as aggregated by ransomware.live. A claim is not proof of compromise."}


# ------------------------------------------------------------------ brand monitoring
def brand_public(b: BrandDomain) -> dict:
    ev = b.evidence or {}
    return {"id": str(b.id), "domain": b.domain, "keyword": b.keyword, "technique": b.technique, "sources": b.sources,
            "similarity": b.similarity, "risk": b.risk, "risk_factors": b.risk_factors, "status": b.status, "active": b.active,
            "first_seen": b.first_seen.isoformat(), "last_seen": b.last_seen.isoformat(),
            "last_checked": b.last_checked.isoformat() if b.last_checked else None,
            "registered": (ev.get("registration") or {}).get("registered"), "registrar": (ev.get("registration") or {}).get("registrar"),
            "ips": ((ev.get("dns") or {}).get("A") or [])[:4], "mx": bool((ev.get("dns") or {}).get("MX")),
            "title": (ev.get("web") or {}).get("title"), "login_form": bool((ev.get("web") or {}).get("login_form")),
            "finding_id": str(b.finding_id) if b.finding_id else None}


@router.get("/brand/domains")
def brand_domains(request: Request, tenant_id: uuid.UUID | None = None, risk: str | None = Query(default=None, max_length=40),
                  status: str | None = Query(default=None, max_length=120), q: str | None = Query(default=None, max_length=120),
                  include_inactive: bool = False, limit: int = Query(default=200, ge=1, le=500),
                  ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        w = [BrandDomain.tenant_id == tf] if tf else []
        if not include_inactive:
            w.append(BrandDomain.active.is_(True))
        summary = dict(db.execute(select(BrandDomain.risk, func.count()).where(*w, BrandDomain.status.not_in(("benign", "false_positive")))
                                  .group_by(BrandDomain.risk)).all())
        if risk:
            w.append(BrandDomain.risk.in_(risk.split(",")))
        if status:
            w.append(BrandDomain.status.in_(status.split(",")))
        if q:
            w.append(BrandDomain.domain.ilike(f"%{q}%"))
        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        rows = db.scalars(select(BrandDomain).where(*w).order_by(BrandDomain.last_seen.desc()).limit(limit)).all()
        rows = sorted(rows, key=lambda b: (order.get(b.risk, 9), -b.similarity))
        prof = db.get(TenantThreatProfile, tf or ctx.tenant_id) if (tf or ctx.tenant_id) else None
        return {"summary": summary, "items": [brand_public(b) for b in rows],
                "last_run": prof.last_brand_run.isoformat() if prof and prof.last_brand_run else None,
                "last_run_detail": prof.brand_run_detail if prof else None}


@router.get("/brand/domains/{bid}")
def brand_domain(bid: uuid.UUID, ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    with tx(ctx) as db:
        b = db.get(BrandDomain, bid)
        if b is None:
            raise _nf()
        events = db.execute(select(BrandDomainEvent, User.email).outerjoin(User, User.id == BrandDomainEvent.actor_user_id)
                            .where(BrandDomainEvent.brand_domain_id == b.id).order_by(BrandDomainEvent.id)).all()
        return {**brand_public(b), "evidence": b.evidence, "takedown": brand_mod.takedown_recommendation(b),
                "events": [{"at": e.at.isoformat(), "kind": e.kind, "from_status": e.from_status, "to_status": e.to_status,
                            "note": e.note, "actor": email} for e, email in events]}


class BrandStatusIn(BaseModel):
    status: Literal["new", "investigating", "takedown_requested", "taken_down", "benign", "false_positive"]
    note: str | None = Field(default=None, max_length=2000)


@router.post("/brand/domains/{bid}/status")
def brand_status(bid: uuid.UUID, body: BrandStatusIn, request: Request, ctx: AuthContext = Depends(require(P.FINDINGS_NOTE))) -> dict:
    if body.status in ("benign", "false_positive") and not (body.note and len(body.note.strip()) >= 10):
        raise HTTPException(422, detail={"code": "reason_required", "message": "Explain the decision (at least 10 characters)."})
    with tx(ctx) as db:
        b = db.get(BrandDomain, bid, with_for_update=True)
        if b is None:
            raise _nf()
        before = b.status
        if b.finding_id and body.status in ("benign", "false_positive") and not has_permission(ctx.role, P.FINDINGS_MANAGE):
            linked = db.get(Finding, b.finding_id)
            if linked is not None and linked.status in ACTIVE:
                # dismissing the domain would mark its finding false positive: an administrator decision
                raise HTTPException(403, detail={"code": "forbidden", "message":
                                                 "Only administrators can dismiss a look-alike domain that has an open finding."})
        b.status = body.status
        db.add(BrandDomainEvent(tenant_id=b.tenant_id, brand_domain_id=b.id, actor_user_id=ctx.user_id, kind="status_changed",
                                from_status=before, to_status=body.status, note=(body.note or "").strip() or None))
        # mirror analyst decisions on the linked finding (never "resolved": that needs DNS evidence)
        if b.finding_id and body.status in ("benign", "false_positive"):
            f = db.get(Finding, b.finding_id)
            if f and f.status in ACTIVE:
                from ...models.asm import FindingEvent
                db.add(FindingEvent(tenant_id=f.tenant_id, finding_id=f.id, actor_user_id=ctx.user_id, kind="status_changed",
                                    from_status=f.status, to_status="false_positive", note=f"Brand monitoring: {body.status}. {body.note or ''}".strip()))
                prev = f.status
                f.status, f.status_reason = "false_positive", f"Brand monitoring decision: {body.status}. {body.note or ''}".strip()
                audit.record(db, actor_of(ctx, request), "finding.status_changed", tenant_id=f.tenant_id, target_type="finding",
                             target_id=f.id, before={"status": prev}, after={"status": "false_positive"},
                             metadata={"via": "brand_monitoring", "brand_domain": b.domain})
        audit.record(db, actor_of(ctx, request), "brand.status_changed", tenant_id=b.tenant_id, target_type="brand_domain", target_id=b.id,
                     before={"status": before}, after={"status": body.status}, metadata={"domain": b.domain})
        return brand_public(b)


class NoteIn(BaseModel):
    note: str = Field(min_length=1, max_length=4000)


@router.post("/brand/domains/{bid}/notes", status_code=201)
def brand_note(bid: uuid.UUID, body: NoteIn, request: Request, ctx: AuthContext = Depends(require(P.FINDINGS_NOTE))) -> dict:
    with tx(ctx) as db:
        b = db.get(BrandDomain, bid)
        if b is None:
            raise _nf()
        db.add(BrandDomainEvent(tenant_id=b.tenant_id, brand_domain_id=b.id, actor_user_id=ctx.user_id, kind="note", note=body.note.strip()))
        audit.record(db, actor_of(ctx, request), "brand.note_added", tenant_id=b.tenant_id, target_type="brand_domain", target_id=b.id)
    return {"status": "added"}


@router.post("/brand/run", status_code=202)
def brand_run(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.SCANS_RUN))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    ratelimit.enforce(f"brand-run:{tid}", 4, 3600)
    ratelimit.client().sadd(BRAND_RUN_KEY, str(tid))
    audit.record_standalone(actor_of(ctx, request), "brand.run_requested", tenant_id=tid, target_type="tenant", target_id=tid)
    return {"status": "queued", "message": "Brand monitoring starts within a minute and usually completes in a few minutes."}


# ------------------------------------------------------------------ phishing analyzer
class AnalyzeIn(BaseModel):
    type: Literal["url", "domain", "email"]
    value: str = Field(min_length=3, max_length=65536)


def analysis_public(a: PhishAnalysis, full: bool = False) -> dict:
    out = {"id": str(a.id), "ref": f"PA-{a.number:06d}", "input_type": a.input_type, "subject": a.subject, "verdict": a.verdict,
           "confidence": a.confidence, "score": a.score, "created_at": a.created_at.isoformat(),
           "indicator_count": sum(1 for i in a.indicators if i.get("weight", 0) > 0)}
    if full:
        out |= {"indicators": a.indicators, "evidence": a.evidence}
    return out


@router.post("/phishing/analyze", status_code=201)
def analyze(body: AnalyzeIn, request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.PHISHING_ANALYZE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    ratelimit.enforce(f"phish:{ctx.user_id}", 30, 3600)
    with tx(ctx) as db:
        labels, own = brand_mod.tenant_brand_inputs(db, tid)
        org = db.get(Tenant, tid)
        org_name = org.name if org else None
    brands = list(dict.fromkeys([*labels, *phishing.COMMON_BRANDS]))
    kw = {"own": own, "brands": brands, "own_labels": labels}
    try:
        if body.type == "url":
            rep = phishing.analyze_url(body.value, **kw)
            subject = rep.evidence["input"]["url"]
        elif body.type == "domain":
            rep = phishing.analyze_domain(body.value, **kw)
            subject = rep.evidence["input"]["domain"]
        else:
            rep = phishing.analyze_email(body.value, org_name=org_name, **kw)
            subject = (rep.evidence["email"]["from"]["address"] or "(no sender)") + " · " + (rep.evidence["email"]["subject"] or "")[:120]
    except phishing.AnalysisError as exc:
        raise HTTPException(422, detail={"code": "invalid_input", "message": str(exc)}) from exc
    verdict, conf, score = phishing.verdict(rep)
    with tx(ctx) as db:
        a = PhishAnalysis(tenant_id=tid, input_type=body.type, subject=subject[:2000], verdict=verdict, confidence=conf, score=score,
                          indicators=sorted(rep.indicators, key=lambda i: -i["weight"]), evidence=rep.evidence, created_by=ctx.user_id)
        db.add(a)
        db.flush()
        audit.record(db, actor_of(ctx, request), "phishing.analyzed", tenant_id=tid, target_type="phish_analysis", target_id=a.id,
                     metadata={"type": body.type, "verdict": verdict, "confidence": conf})
        return analysis_public(a, full=True)


@router.get("/phishing/analyses")
def analyses(request: Request, tenant_id: uuid.UUID | None = None, limit: int = Query(default=50, ge=1, le=200),
             ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        w = [PhishAnalysis.tenant_id == tf] if tf else []
        rows = db.scalars(select(PhishAnalysis).where(*w).order_by(PhishAnalysis.created_at.desc()).limit(limit)).all()
        since = datetime.now(timezone.utc) - timedelta(days=30)
        counts = dict(db.execute(select(PhishAnalysis.verdict, func.count()).where(*w, PhishAnalysis.created_at >= since)
                                 .group_by(PhishAnalysis.verdict)).all())
        return {"items": [analysis_public(a) for a in rows], "verdicts_30d": counts}


@router.get("/phishing/analyses/{aid}")
def analysis(aid: uuid.UUID, ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    with tx(ctx) as db:
        a = db.get(PhishAnalysis, aid)
        if a is None:
            raise _nf()
        return analysis_public(a, full=True)


# ------------------------------------------------------------------ cyber news
def relevance_context(db, tenant_id: uuid.UUID | None) -> dict:
    if tenant_id is None:
        return {"cves": set(), "tech": [], "actors": set()}
    cves = set(db.scalars(select(Finding.cve_id).where(Finding.tenant_id == tenant_id, Finding.cve_id.is_not(None))).all())
    sw = db.scalars(select(Software.display_name).where(Software.tenant_id == tenant_id, Software.status == "active").distinct()).all()
    t = db.get(Tenant, tenant_id)
    actors: set[str] = set()
    if t:
        prof = ransomware.profile_of(db, t)
        if prof["sector"]:
            since = datetime.now(timezone.utc) - timedelta(days=90)
            actors = set(db.scalars(select(RwVictim.group_name).where(RwVictim.sector == prof["sector"], RwVictim.discovered >= since)
                                    .group_by(RwVictim.group_name).order_by(func.count().desc()).limit(15)).all())
    return {"cves": cves, "tech": [s.lower() for s in sw], "actors": {a.lower() for a in actors}}


def relevance(n: NewsItem, rc: dict) -> tuple[int, list[str]]:
    why, score = [], 0
    hit = [c for c in n.cve_ids if c in rc["cves"]]
    if hit:
        score += 50
        why.append(f"Mentions {', '.join(hit[:3])}, which affects your assets")
    tech = [t for t in n.technologies if any(t.lower() in s or s in t.lower() for s in rc["tech"])]
    if tech:
        score += 30
        why.append(f"Mentions technology in your inventory: {', '.join(tech[:3])}")
    act = [a for a in n.actors if a.lower() in rc["actors"]]
    if act:
        score += 20
        why.append(f"Mentions {', '.join(act[:3])}, active against your sector")
    return score, why


def news_public(n: NewsItem, rc: dict, bookmarked: set[int]) -> dict:
    score, why = relevance(n, rc)
    return {"id": n.id, "title": n.title, "url": n.url, "source": n.source, "also_reported": n.also_reported, "summary": n.summary,
            "published": n.published.isoformat(), "categories": n.categories, "cve_ids": n.cve_ids, "actors": n.actors,
            "technologies": n.technologies, "severity": n.severity, "relevance": score, "relevance_reasons": why,
            "bookmarked": n.id in bookmarked}


@router.get("/news")
def news(request: Request, tenant_id: uuid.UUID | None = None, q: str | None = Query(default=None, max_length=120),
         category: str | None = Query(default=None, max_length=40), source: str | None = Query(default=None, max_length=60),
         relevant: bool = False, bookmarked: bool = False, days: int = Query(default=30, ge=1, le=180),
         limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
         ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        rc = relevance_context(db, tf or ctx.tenant_id)
        marks = set(db.scalars(select(NewsBookmark.news_id).where(NewsBookmark.user_id == ctx.user_id)).all())
        w = [NewsItem.published >= datetime.now(timezone.utc) - timedelta(days=days)]
        if q:
            w.append(or_(NewsItem.title.ilike(f"%{q}%"), NewsItem.summary.ilike(f"%{q}%"), NewsItem.cve_ids.any(q.upper())))
        if category:
            w.append(NewsItem.categories.any(category))
        if source:
            w.append(NewsItem.source == source)
        if bookmarked:
            w.append(NewsItem.id.in_(marks or {-1}))
        stmt = select(NewsItem).where(*w).order_by(NewsItem.published.desc())
        if relevant:
            items = [news_public(n, rc, marks) for n in db.scalars(stmt.limit(1000)).all()]
            items = [i for i in items if i["relevance"] > 0]
            total = len(items)
            items = items[offset:offset + limit]
        else:
            total = db.scalar(select(func.count()).select_from(NewsItem).where(*w)) or 0
            items = [news_public(n, rc, marks) for n in db.scalars(stmt.limit(limit).offset(offset)).all()]
        sources = [s for s, in db.execute(select(NewsItem.source).group_by(NewsItem.source).order_by(NewsItem.source)).all()]
        return {"total": total, "items": items, "sources": sources}


@router.post("/news/{nid}/bookmark", status_code=201)
def bookmark(nid: int, ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    with tx(ctx) as db:
        if db.get(NewsItem, nid) is None:
            raise _nf()
        if db.get(NewsBookmark, (ctx.user_id, nid)) is None:
            db.add(NewsBookmark(user_id=ctx.user_id, news_id=nid, tenant_id=ctx.tenant_id))
    return {"bookmarked": True}


@router.delete("/news/{nid}/bookmark")
def unbookmark(nid: int, ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    with tx(ctx) as db:
        b = db.get(NewsBookmark, (ctx.user_id, nid))
        if b is not None:
            db.delete(b)
    return {"bookmarked": False}


# ------------------------------------------------------------------ overview highlights
def threat_highlights(db, tenant_id: uuid.UUID | None) -> dict:
    """Ransomware, brand, phishing and news items relevant to the organization (spec 6.G)."""
    out: dict = {}
    t = db.get(Tenant, tenant_id) if tenant_id else None
    if t:
        prof = ransomware.profile_of(db, t)
        since = datetime.now(timezone.utc) - timedelta(days=30)
        if prof["sector"]:
            rows = db.execute(select(RwVictim.group_name, func.count()).where(RwVictim.sector == prof["sector"], RwVictim.discovered >= since)
                              .group_by(RwVictim.group_name).order_by(func.count().desc()).limit(5)).all()
            out["ransomware_in_sector"] = {"sector": prof["sector"], "groups": [{"group": g, "claims": n} for g, n in rows]}
        out["ransomware_claims"] = db.scalar(select(func.count()).select_from(Finding).where(
            Finding.tenant_id == t.id, Finding.rule_id == "ransomware.leak_site_claim", Finding.status.in_(ACTIVE))) or 0
        br = db.scalars(select(BrandDomain).where(BrandDomain.tenant_id == t.id, BrandDomain.active.is_(True), BrandDomain.risk.in_(("high", "medium")),
                                                  BrandDomain.status.not_in(("benign", "false_positive", "taken_down")))
                        .order_by(BrandDomain.last_seen.desc()).limit(5)).all()
        out["brand_alerts"] = [{"id": str(b.id), "domain": b.domain, "risk": b.risk, "first_seen": b.first_seen.isoformat()} for b in br]
        out["phishing_30d"] = dict(db.execute(select(PhishAnalysis.verdict, func.count()).where(
            PhishAnalysis.tenant_id == t.id, PhishAnalysis.created_at >= since).group_by(PhishAnalysis.verdict)).all())
    rc = relevance_context(db, tenant_id)
    recent = db.scalars(select(NewsItem).where(NewsItem.published >= datetime.now(timezone.utc) - timedelta(days=7))
                        .order_by(NewsItem.published.desc()).limit(300)).all()
    ranked = sorted((news_public(n, rc, set()) for n in recent), key=lambda x: (-x["relevance"], -x["severity"], x["published"]), reverse=False)
    out["news"] = [{k: n[k] for k in ("id", "title", "url", "source", "published", "relevance", "relevance_reasons", "severity", "categories")}
                   for n in ranked[:5]]
    return out
