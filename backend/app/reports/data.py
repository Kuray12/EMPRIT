"""Assemble report data for one organization and period. Every number comes from tenant-scoped queries
(RLS); nothing is estimated or invented. Findings are reported in their current state; period metrics
(new, resolved, reopened, validations) come from timestamps and the finding history."""
from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime, timedelta

from sqlalchemy import and_, func, or_, select, text

from ..models import Tenant
from ..models.asm import Asset, Evidence, Finding, FindingEvent, Validation
from ..models.ops import TenantBranding
from ..models.posture import ImprovementItem, RatingSnapshot
from ..models.threat import BrandDomain, NewsItem, PhishAnalysis
from ..posture import rating as rating_mod
from ..scanning.findings_engine import ACTIVE
from ..scanning.rules import RULES
from .catalog import CATEGORIES, SECTIONS

SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def module_clause(modules: list[str] | None):
    """SQL filter for findings belonging to rating modules (same mapping as the rating engine)."""
    if modules is None:
        return None
    parts = []
    for m in modules:
        if m == "vulnerability-intel":
            parts.append(or_(Finding.category == "vulnerability", Finding.source_engine == "nuclei", Finding.cve_id.is_not(None)))
        elif m == "api-security":
            parts.append(Finding.category == "api")
        elif m == "dns-tls":
            parts.append(Finding.category.in_(["dns", "email", "tls"]))
        elif m == "brand":
            parts.append(Finding.category == "brand")
        elif m == "ransomware":
            parts.append(Finding.category == "ransomware")
        elif m == "asm":
            parts.append(and_(Finding.category.not_in(["api", "dns", "email", "tls", "brand", "ransomware", "vulnerability"]),
                              Finding.source_engine != "nuclei", Finding.cve_id.is_(None)))
    return or_(*parts) if parts else Finding.id.is_(None)


def _period_metrics(db, scope, start: datetime, end: datetime) -> dict:
    w = [scope] if scope is not None else []
    new = db.scalar(select(func.count()).select_from(Finding).where(*w, Finding.first_seen >= start, Finding.first_seen < end)) or 0
    resolved = db.scalar(select(func.count()).select_from(Finding).where(*w, Finding.resolved_at >= start, Finding.resolved_at < end)) or 0
    reopened = db.scalar(select(func.count()).select_from(FindingEvent).join(Finding, Finding.id == FindingEvent.finding_id)
                         .where(*w, FindingEvent.kind == "regressed", FindingEvent.at >= start, FindingEvent.at < end)) or 0
    validations = db.execute(select(Validation.status, func.count()).join(Finding, Finding.id == Validation.finding_id)
                             .where(*w, Validation.finished_at >= start, Validation.finished_at < end).group_by(Validation.status)).all()
    new_crit = db.scalar(select(func.count()).select_from(Finding).where(*w, Finding.first_seen >= start, Finding.first_seen < end,
                                                                         Finding.severity.in_(("critical", "high")))) or 0
    return {"new": new, "new_critical_high": new_crit, "resolved": resolved, "reopened": reopened, "validations": dict(validations)}


def _snapshot_at(db, tenant_id: uuid.UUID, when: datetime) -> RatingSnapshot | None:
    return db.scalar(select(RatingSnapshot).where(RatingSnapshot.tenant_id == tenant_id, RatingSnapshot.calculated_at <= when)
                     .order_by(RatingSnapshot.calculated_at.desc()).limit(1))


def _guidance(db, f: Finding) -> dict:
    rule = RULES.get(f.rule_id)
    if rule:
        return {"description": rule.description, "why": rule.why, "impact": rule.impact, "remediation": rule.remediation,
                "quick_fix": rule.quick_fix, "permanent_fix": rule.permanent_fix, "verification": rule.verification,
                "references": rule.references[:6], "config_example": rule.config_example}
    from ..api.routes.findings import dynamic_guidance

    g = dynamic_guidance(db, f) or {}
    return {k: g.get(k) for k in ("description", "why", "impact", "remediation", "quick_fix", "permanent_fix", "verification", "references",
                                  "config_example")}


def build(db, tenant_id: uuid.UUID, category: str, sections: list[str], start: datetime, end: datetime, *,
          compare: bool, options: dict | None = None) -> dict:
    options = options or {}
    cat = CATEGORIES[category]
    tenant = db.get(Tenant, tenant_id)
    branding = db.get(TenantBranding, tenant_id)
    scope = module_clause(cat["modules"])
    sw = [Finding.tenant_id == tenant_id] + ([scope] if scope is not None else [])
    span = end - start
    out: dict = {
        "category": category, "category_name": cat["name"], "sections": [s for s in sections if s in SECTIONS],
        "section_names": SECTIONS,
        "organization": {"name": (branding.display_name if branding and branding.display_name else tenant.name), "legal_name": tenant.name,
                         "industry": tenant.industry, "country": tenant.country},
        "branding": {"accent": (branding.accent_color if branding and branding.accent_color else "#127d98"),
                     "footer": branding.footer_text if branding else None, "has_logo": bool(branding and branding.logo_mime)},
        "period": {"start": start, "end": end, "days": max(1, round(span.total_seconds() / 86400)), "compare": compare},
    }
    # ---------------------------------------------------------------- metrics and distribution
    open_rows = db.scalars(select(Finding).where(*sw, Finding.status.in_(ACTIVE))).all()
    out["open"] = {"total": len(open_rows), "by_severity": {s: sum(1 for f in open_rows if f.severity == s) for s in SEV_ORDER},
                   "by_category": dict(Counter(f.category for f in open_rows).most_common()),
                   "accepted": db.scalar(select(func.count()).select_from(Finding).where(*sw, Finding.status == "accepted_risk")) or 0}
    out["metrics"] = _period_metrics(db, and_(*sw), start, end)
    if compare:
        out["previous_metrics"] = _period_metrics(db, and_(*sw), start - span, start)
    # ---------------------------------------------------------------- rating
    cur = _snapshot_at(db, tenant_id, end)
    before = _snapshot_at(db, tenant_id, start)
    hist = db.scalars(select(RatingSnapshot).where(RatingSnapshot.tenant_id == tenant_id, RatingSnapshot.calculated_at >= start,
                                                   RatingSnapshot.calculated_at <= end).order_by(RatingSnapshot.calculated_at)).all()
    order = [k for k, _ in rating_mod.MODULES]
    out["rating"] = None
    if cur:
        g, label = rating_mod.grade(cur.score)
        out["rating"] = {
            "score": cur.score, "grade": g, "grade_label": label, "coverage_pct": cur.coverage_pct, "confidence": cur.confidence,
            "cap": cur.cap, "calculated_at": cur.calculated_at, "start_score": before.score if before else None,
            "movement": (cur.score - before.score) if before and cur.score is not None and before.score is not None else None,
            "modules": sorted(cur.modules.values(), key=lambda m: order.index(m["key"]) if m["key"] in order else 99),
            "by_severity": cur.breakdown.get("by_severity", {}),
            "reasons": [r for h in hist for r in (h.reasons or []) if r.get("impact")][-15:],
            "trend": [(h.calculated_at, h.score) for h in hist if h.score is not None],
        }
    # ---------------------------------------------------------------- assets
    if "assets" in sections or "executive_summary" in sections:
        assets = db.scalars(select(Asset).where(Asset.tenant_id == tenant_id, Asset.status == "active")).all()
        out["assets"] = {
            "total": len(assets), "by_kind": dict(Counter(a.kind for a in assets).most_common()),
            "new_in_period": sum(1 for a in assets if start <= a.first_seen < end),
            "removed_in_period": db.scalar(text("SELECT count(*) FROM asset_changes WHERE tenant_id = :t AND change = 'removed' AND at >= :s AND at < :e"),
                                           {"t": tenant_id, "s": start, "e": end}) or 0,
            "top_risk": [{"kind": a.kind, "value": a.value, "risk": a.risk_score or 0, "criticality": a.criticality}
                         for a in sorted(assets, key=lambda a: -(a.risk_score or 0))[:15]],
            "services": sorted(a.value for a in assets if a.kind == "service")[:40],
        }
    # ---------------------------------------------------------------- critical findings and details
    prio = func.coalesce(Finding.priority, Finding.risk_score)
    crit = db.scalars(select(Finding).where(*sw, Finding.status.in_(ACTIVE), Finding.severity.in_(("critical", "high")))
                      .order_by(prio.desc(), Finding.number).limit(int(options.get("max_findings", 40)))).all()
    out["critical_findings"] = [_finding_brief(f) for f in crit]
    if "finding_details" in sections or "evidence_appendix" in sections:
        detail_rows = db.scalars(select(Finding).where(*sw, Finding.status.in_(ACTIVE), Finding.severity != "info")
                                 .order_by(prio.desc(), Finding.number).limit(int(options.get("max_details", 25)))).all()
        details = []
        for f in detail_rows:
            ev = db.get(Evidence, f.latest_evidence_id) if f.latest_evidence_id else None
            vals = db.scalars(select(Validation).where(Validation.finding_id == f.id).order_by(Validation.created_at.desc()).limit(3)).all()
            details.append({**_finding_brief(f), "guidance": _guidance(db, f), "details": f.details or {},
                            "evidence": {"captured_at": ev.captured_at, "data": ev.data, "sha256": ev.sha256} if ev else None,
                            "validations": [{"ref": f"V-{v.number:06d}", "status": v.status, "detail": v.detail, "at": v.finished_at or v.created_at}
                                            for v in vals]})
        out["finding_details"] = details
    # ---------------------------------------------------------------- remediation and validation
    if "remediation_progress" in sections or "executive_summary" in sections:
        from ..models.asm import Finding as Fd

        now = end
        active_w = sw + [Fd.status.in_(ACTIVE)]
        resolved = db.scalars(select(Fd).where(*sw, Fd.resolved_at >= start, Fd.resolved_at < end)).all()
        mttr = [(f.resolved_at - f.first_seen).total_seconds() / 86400 for f in resolved if f.resolved_at]
        out["remediation"] = {
            "overdue": db.scalar(select(func.count()).select_from(Fd).where(*active_w, Fd.due_at < now)) or 0,
            "unassigned": db.scalar(select(func.count()).select_from(Fd).where(*active_w, Fd.owner_user_id.is_(None), Fd.owner_team.is_(None))) or 0,
            "unable_to_verify": db.scalar(select(func.count()).select_from(Fd).where(*sw, Fd.status == "unable_to_verify")) or 0,
            "resolved": len(resolved), "within_sla": sum(1 for f in resolved if f.due_at is None or f.resolved_at <= f.due_at),
            "mttr_days": round(sum(mttr) / len(mttr), 1) if mttr else None,
        }
    if "validation_history" in sections:
        vals = db.execute(select(Validation, Finding).join(Finding, Finding.id == Validation.finding_id)
                          .where(*sw, Validation.created_at >= start, Validation.created_at < end)
                          .order_by(Validation.created_at.desc()).limit(60)).all()
        out["validation_history"] = [{"ref": f"V-{v.number:06d}", "finding": f"F-{f.number:06d}", "title": f.title, "trigger": v.trigger,
                                      "validator": v.validator, "status": v.status, "at": v.finished_at or v.created_at,
                                      "result": v.resulting_status} for v, f in vals]
    if "improvement_plan" in sections:
        items = db.scalars(select(ImprovementItem).where(ImprovementItem.tenant_id == tenant_id, ImprovementItem.status != "done")
                           .order_by(ImprovementItem.priority.desc()).limit(30)).all()
        done = db.scalar(select(func.count()).select_from(ImprovementItem).where(
            ImprovementItem.tenant_id == tenant_id, ImprovementItem.completed_at >= start, ImprovementItem.completed_at < end)) or 0
        out["improvement_plan"] = {"completed_in_period": done, "items": [
            {"ref": f"REC-{i.number:05d}", "title": i.title, "horizon": i.horizon, "status": i.status, "team": i.owner_team or i.details.get("team"),
             "due": i.due_at, "impact": float(i.est_impact) if i.est_impact is not None else None, "effort": i.details.get("effort"),
             "steps": (i.details.get("steps") or [])[:4], "validation": i.details.get("validation")} for i in items]}
    # ---------------------------------------------------------------- vulnerabilities / APIs / DNS-TLS
    if "vulnerabilities" in sections:
        vrows = db.execute(text("""
            SELECT f.id, f.number, f.title, f.severity, f.vuln_status, f.cve_id, f.priority, f.location, c.cvss_score, e.score epss,
                   (k.cve_id IS NOT NULL) kev, k.ransomware_use
            FROM findings f LEFT JOIN cves c ON c.id = f.cve_id LEFT JOIN epss e ON e.cve_id = f.cve_id LEFT JOIN kev k ON k.cve_id = f.cve_id
            WHERE f.tenant_id = :t AND f.cve_id IS NOT NULL AND f.status = ANY(:a)
            ORDER BY f.priority DESC NULLS LAST LIMIT 60"""), {"t": tenant_id, "a": list(ACTIVE)}).all()
        out["vulnerabilities"] = {
            "by_status": dict(Counter(r.vuln_status for r in vrows)), "kev": sum(1 for r in vrows if r.kev),
            "ransomware_use": sum(1 for r in vrows if r.ransomware_use == "Known"),
            "software": db.execute(text("SELECT display_name, version, count(*) FROM software WHERE tenant_id = :t AND status = 'active' "
                                        "GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 20"), {"t": tenant_id}).all(),
            "rows": [{"ref": f"F-{r.number:06d}", "cve": r.cve_id, "title": r.title, "severity": r.severity, "status": r.vuln_status,
                      "priority": r.priority, "cvss": float(r.cvss_score) if r.cvss_score is not None else None,
                      "epss": float(r.epss) if r.epss is not None else None, "kev": r.kev, "location": r.location.split("#")[0]} for r in vrows],
        }
    for key, cats in (("apis", ["api"]), ("dns_tls", ["dns", "email", "tls"])):
        if key in sections:
            rows = db.scalars(select(Finding).where(Finding.tenant_id == tenant_id, Finding.status.in_(ACTIVE), Finding.category.in_(cats))
                              .order_by(Finding.risk_score.desc()).limit(40)).all()
            out[key] = [_finding_brief(f) for f in rows]
    if "apis" in sections:
        out["api_assets"] = [a for a, in db.execute(select(Asset.value).where(Asset.tenant_id == tenant_id, Asset.kind == "api",
                                                                               Asset.status == "active")).all()]
    # ---------------------------------------------------------------- threat intelligence
    if "ransomware" in sections:
        from ..threat import ransomware

        out["ransomware"] = ransomware.overview(db, tenant, days=out["period"]["days"])
    if "brand" in sections:
        rows = db.scalars(select(BrandDomain).where(BrandDomain.tenant_id == tenant_id, BrandDomain.last_seen >= start)
                          .order_by(BrandDomain.last_seen.desc())).all()
        order_r = {"high": 0, "medium": 1, "low": 2, "info": 3}
        rows = sorted(rows, key=lambda b: (order_r.get(b.risk, 9), -b.similarity))
        out["brand"] = {"by_risk": dict(Counter(b.risk for b in rows)), "new_in_period": sum(1 for b in rows if b.first_seen >= start),
                        "taken_down": sum(1 for b in rows if b.status == "taken_down"),
                        "rows": [{"domain": b.domain, "risk": b.risk, "technique": b.technique, "similarity": b.similarity, "status": b.status,
                                  "first_seen": b.first_seen, "registered": (b.evidence.get("registration") or {}).get("registered"),
                                  "factors": [f["factor"] for f in b.risk_factors if f.get("points", 0) > 0][:3]} for b in rows[:40]]}
    if "phishing" in sections:
        rows = db.scalars(select(PhishAnalysis).where(PhishAnalysis.tenant_id == tenant_id, PhishAnalysis.created_at >= start,
                                                      PhishAnalysis.created_at < end).order_by(PhishAnalysis.created_at.desc())).all()
        out["phishing"] = {"by_verdict": dict(Counter(a.verdict for a in rows)), "total": len(rows),
                           "rows": [{"ref": f"PA-{a.number:06d}", "type": a.input_type, "subject": a.subject[:120], "verdict": a.verdict,
                                     "confidence": a.confidence, "at": a.created_at,
                                     "indicators": [i["text"] for i in a.indicators if i.get("weight", 0) > 0][:3]} for a in rows[:40]]}
    if "threat_news" in sections:
        from ..api.routes.threat import relevance, relevance_context

        rc = relevance_context(db, tenant_id)
        items = db.scalars(select(NewsItem).where(NewsItem.published >= start, NewsItem.published < end)
                           .order_by(NewsItem.published.desc()).limit(500)).all()
        ranked = sorted(((relevance(n, rc), n) for n in items), key=lambda x: (-x[0][0], -x[1].severity))
        out["threat_news"] = [{"title": n.title, "source": n.source, "url": n.url, "published": n.published, "why": why,
                               "categories": n.categories, "cves": n.cve_ids[:4]} for (score, why), n in ranked[:12] if score > 0 or n.severity >= 60]
    out["executive"] = executive_summary(out)
    return out


def _finding_brief(f: Finding) -> dict:
    return {"ref": f"F-{f.number:06d}", "title": f.title, "severity": f.severity, "status": f.status, "category": f.category,
            "location": f.location.split("#")[0], "priority": f.priority if f.priority is not None else f.risk_score,
            "first_seen": f.first_seen, "due_at": f.due_at, "vuln_status": f.vuln_status, "cve": f.cve_id, "rule": f.rule_id,
            "confidence": f.confidence}


def executive_summary(d: dict) -> list[str]:
    """Plain-language statements derived from the data above (no free-text generation)."""
    out = []
    r = d.get("rating")
    if r and r["score"] is not None:
        mv = r["movement"]
        out.append(f"The security rating is {r['score']} ({r['grade']} — {r['grade_label']}) with {r['coverage_pct']}% assessment coverage "
                   f"and {r['confidence']} confidence" + (f"; it moved {'+' if mv > 0 else ''}{mv} points during the period." if mv else "."))
    elif r:
        out.append(f"No rating is published: only {r['coverage_pct']}% of the rating weight has current assessment data.")
    o, m = d["open"], d["metrics"]
    crit = o["by_severity"]["critical"] + o["by_severity"]["high"]
    out.append(f"{o['total']} findings in scope are unresolved, {crit} of them critical or high.")
    pm = d.get("previous_metrics")
    trend = f" (previous period: {pm['new']} new, {pm['resolved']} resolved)" if pm else ""
    out.append(f"During the period {m['new']} findings were detected and {m['resolved']} were verified as fixed; "
               f"{m['reopened']} regressed after a fix{trend}.")
    rem = d.get("remediation")
    if rem and rem["overdue"]:
        out.append(f"{rem['overdue']} unresolved findings are past their remediation deadline.")
    v = d.get("vulnerabilities")
    if v and v["kev"]:
        out.append(f"{v['kev']} vulnerability findings concern CVEs in the CISA Known Exploited Vulnerabilities catalogue.")
    b = d.get("brand")
    if b and (b["by_risk"].get("high") or b["by_risk"].get("medium")):
        out.append(f"Brand monitoring tracked {b['by_risk'].get('high', 0)} high-risk and {b['by_risk'].get('medium', 0)} medium-risk look-alike domains.")
    rw = d.get("ransomware")
    if rw and rw.get("exposure", {}).get("claims"):
        out.append("The organization is named in a ransomware leak-site claim that requires verification by incident response.")
    p = d.get("improvement_plan")
    if p and p["items"]:
        top = p["items"][0]
        out.append(f"The highest-priority improvement action is {top['ref']}: {top['title']}.")
    return out
