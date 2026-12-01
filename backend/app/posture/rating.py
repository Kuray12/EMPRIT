"""Security Rating Engine (spec §6.A, §7.15, §15).

Model
-----
* Each finding that is still a risk carries a penalty:  severity × confidence × evidence × KEV × triage.
  Accepted risk still counts (×0.75): accepting a risk is not fixing it. False positives are excluded
  (an administrator decision, recorded with a reason in the finding history).
* A module score is 100 × Π(1 − pₖ/100) over its penalties sorted from largest to smallest, where the k-th
  penalty is damped by 0.85ᵏ (many similar issues hurt, but each additional one less). Points lost per
  finding are computed in that order, so the contributions add up exactly to 100 − module score.
* Coverage: a module is assessed only when recent assessment data exists (e.g. a scan with the relevant
  stages finished in the last 30 days); its coverage is the share of verified targets assessed.
  Modules without data are N/A and receive no points.
* Overall = Σ(weight × coverage × module score) / Σ(weight × coverage), capped at
  100 − (100 − coverage %) × 0.5 so a partially assessed organization cannot reach a perfect score.
  Below 40 % coverage no overall score is published.
* Ratings only improve through validated outcomes: a finding stops counting when it is resolved, which in
  EMPRIT requires fresh passing evidence (scan re-check or Resolve & Revalidate).
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, text

from ..models.asm import Finding, Scan, ScopeTarget
from ..scanning import profiles
from ..scanning.findings_engine import ACTIVE

MODULES: list[tuple[str, str]] = [
    ("asm", "Attack Surface"), ("vulnerability-intel", "Vulnerability Intelligence"), ("api-security", "API Security"),
    ("dns-tls", "DNS / TLS / Email"), ("brand", "Brand & Phishing"), ("ransomware", "Ransomware Readiness"),
    ("hygiene", "Security Hygiene"),
]
MODULE_NAME = dict(MODULES)
DEFAULT_WEIGHTS = {"asm": 25, "vulnerability-intel": 25, "api-security": 15, "dns-tls": 10, "brand": 10, "ransomware": 10, "hygiene": 5}
SEVERITY = {"critical": 35.0, "high": 18.0, "medium": 7.0, "low": 2.0, "info": 0.0}
CONFIDENCE = {"confirmed": 1.0, "firm": 0.9, "tentative": 0.6}
EVIDENCE = {"confirmed_vulnerable": 1.0, "potentially_affected": 0.8, "needs_verification": 0.35, "fixed_verified": 0.0}
DECAY = 0.85
FRESH_DAYS = 30
MIN_COVERAGE = 40
REMOTE_RULES = ("net.exposed_remote_access", "web.content.portal", "web.content.admin_interface", "net.ssh_exposed")
GRADES = [(90, "A", "Excellent"), (80, "B", "Good"), (70, "C", "Moderate"), (60, "D", "Poor"), (0, "F", "Critical")]


def grade(score: int | None) -> tuple[str | None, str | None]:
    if score is None:
        return None, None
    return next((g, label) for floor, g, label in GRADES if score >= floor)


@dataclass
class F:
    id: str
    title: str
    rule_id: str
    category: str
    severity: str
    confidence: str
    status: str
    vuln_status: str | None
    cve_id: str | None
    source_engine: str
    kev: bool
    kev_ransomware: bool
    due_at: datetime | None
    owner: bool
    location: str
    details: dict = field(default_factory=dict)


@dataclass
class Coverage:
    status: str          # assessed | partial | stale | no_data
    fraction: float      # 0..1
    note: str
    last_data: datetime | None = None


@dataclass
class Inputs:
    findings: list[F]
    coverage: dict[str, Coverage]
    freshest_scan: datetime | None


def module_of(f: F) -> str:
    if f.category == "vulnerability" or f.source_engine == "nuclei" or f.cve_id:
        return "vulnerability-intel"
    if f.category == "api":
        return "api-security"
    if f.category in ("dns", "email", "tls"):
        return "dns-tls"
    if f.category == "brand":
        return "brand"
    if f.category == "ransomware":
        return "ransomware"
    return "asm"


def penalty(f: F) -> float:
    p = SEVERITY.get(f.severity, 0.0) * CONFIDENCE.get(f.confidence, 0.8)
    if f.vuln_status in EVIDENCE:
        p *= EVIDENCE[f.vuln_status]
    if f.kev:
        p = min(45.0, p * 1.3)
    if f.status == "accepted_risk":
        p *= 0.75
    return round(p, 3)


def _product(items: list[tuple[F, float, str]]) -> tuple[float, list[dict]]:
    """items: (finding, penalty, reason) -> (score, contributions with exact points lost)."""
    score, out = 100.0, []
    for k, (f, p, why) in enumerate(sorted(items, key=lambda x: -x[1])):
        eff = p * (DECAY ** k)
        new = score * (1 - eff / 100)
        out.append({"finding_id": f.id, "title": f.title, "severity": f.severity, "status": f.status, "reason": why,
                    "penalty": round(p, 2), "points": round(score - new, 3)})
        score = new
    return score, out


def calculate(inp: Inputs, weights: dict[str, float], *, exclude: set[str] | None = None,
              coverage_override: dict[str, Coverage] | None = None) -> dict:
    exclude = exclude or set()
    cov = {**inp.coverage, **(coverage_override or {})}
    live = [f for f in inp.findings if f.id not in exclude and f.status != "false_positive"]
    per: dict[str, list[tuple[F, float, str]]] = {m: [] for m, _ in MODULES}
    for f in live:
        p = penalty(f)
        if p > 0:
            per[module_of(f)].append((f, p, f"{f.severity} {f.rule_id}"))
        # ransomware readiness: initial-access exposure and CVEs used in ransomware campaigns (context, not compromise)
        if f.rule_id in REMOTE_RULES:
            per["ransomware"].append((f, 15.0 * (0.75 if f.status == "accepted_risk" else 1), "remote access exposed (common ransomware entry point)"))
        if f.kev_ransomware:
            per["ransomware"].append((f, 25.0 * EVIDENCE.get(f.vuln_status or "", 1.0) * (0.75 if f.status == "accepted_risk" else 1),
                                      "CVE used in ransomware campaigns (CISA KEV)"))
    modules: dict[str, dict] = {}
    for key, name in MODULES:
        c = cov.get(key) or Coverage("no_data", 0.0, "No assessment data.")
        m = {"key": key, "name": name, "weight": float(weights.get(key, 0)), "coverage": round(c.fraction, 3),
             "coverage_status": c.status, "note": c.note, "last_data": c.last_data.isoformat() if c.last_data else None,
             "score": None, "contributions": [], "factors": []}
        if c.status in ("assessed", "partial") and c.fraction > 0:
            if key == "hygiene":
                score, factors = hygiene(live)
                m["factors"] = factors
            else:
                score, contrib = _product(per[key])
                m["contributions"] = contrib
            m["score"] = round(score, 1)
        modules[key] = m
    eff = {k: m["weight"] * m["coverage"] for k, m in modules.items() if m["score"] is not None}
    total_w = sum(float(weights.get(k, 0)) for k, _ in MODULES) or 1.0
    denom = sum(eff.values())
    coverage_pct = round(100 * denom / total_w)
    raw = sum(modules[k]["score"] * w for k, w in eff.items()) / denom if denom else None
    cap = round(100 - (100 - coverage_pct) * 0.5)
    if raw is None or coverage_pct < MIN_COVERAGE:
        score = None
    else:
        score = int(round(min(raw, cap)))
    # overall impact of every contribution (before the cap) for explanations and breakdowns
    contributions = []
    for k, m in modules.items():
        share = (eff.get(k, 0) / denom) if denom else 0
        for c in m["contributions"]:
            contributions.append({**c, "module": k, "impact": round(c["points"] * share, 3)})
        for fct in m["factors"]:
            contributions.append({"finding_id": None, "title": fct["factor"], "severity": None, "status": None, "reason": "hygiene",
                                  "penalty": None, "points": fct["points"], "module": k, "impact": round(fct["points"] * share, 3)})
    contributions.sort(key=lambda c: -c["impact"])
    by_sev: dict[str, float] = {}
    for c in contributions:
        if c["severity"]:
            by_sev[c["severity"]] = round(by_sev.get(c["severity"], 0) + c["impact"], 2)
    g, label = grade(score)
    fresh = inp.freshest_scan
    age = (datetime.now(timezone.utc) - fresh).days if fresh else None
    confidence = ("high" if coverage_pct >= 80 and age is not None and age <= 7 else
                  "medium" if coverage_pct >= 60 else "low")
    return {
        "score": score, "grade": g, "grade_label": label, "raw_score": round(raw, 2) if raw is not None else None,
        "cap": cap if raw is not None and raw > cap else None, "coverage_pct": coverage_pct, "confidence": confidence,
        "effective": round(min(raw, cap), 3) if raw is not None and coverage_pct >= MIN_COVERAGE else None,
        "modules": {k: {kk: vv for kk, vv in m.items() if kk != "contributions"} | {"contributions": m["contributions"][:50]}
                    for k, m in modules.items()},
        "contributions": contributions,
        "breakdown": {"by_severity": by_sev,
                      "by_module": {k: round((100 - m["score"]) * (eff.get(k, 0) / denom), 2) for k, m in modules.items()
                                    if m["score"] is not None and denom}},
        "status": "ok" if score is not None else "insufficient_coverage",
    }


def hygiene(live: list[F]) -> tuple[float, list[dict]]:
    """Remediation discipline: overdue SLAs, unowned critical/high findings, unverifiable findings, regressions."""
    active = [f for f in live if f.status in ACTIVE and f.severity != "info"]
    if not active:
        return 100.0, []
    n = len(active)
    now = datetime.now(timezone.utc)
    overdue = sum(1 for f in active if f.due_at and f.due_at < now)
    crit = [f for f in active if f.severity in ("critical", "high")]
    unowned = sum(1 for f in crit if not f.owner)
    unable = sum(1 for f in active if f.status == "unable_to_verify")
    reopened = sum(1 for f in active if f.status == "reopened")
    factors = []
    for pts, cnt, base, text_ in ((40, overdue, n, "past their remediation SLA"), (20, unowned, len(crit) or 1, "critical/high without an owner"),
                                  (20, unable, n, "could not be verified"), (20, reopened, n, "reopened after being fixed (regressions)")):
        if cnt:
            lost = round(pts * cnt / base, 2)
            factors.append({"factor": f"{cnt} finding(s) {text_}", "points": lost})
    return max(0.0, 100 - sum(x["points"] for x in factors)), factors


# ------------------------------------------------------------------ inputs from the database
def load_inputs(db, tenant_id: uuid.UUID) -> Inputs:
    now = datetime.now(timezone.utc)
    rows = db.execute(text("""
        SELECT f.id, f.title, f.rule_id, f.category, f.severity, f.confidence, f.status, f.vuln_status, f.cve_id, f.source_engine,
               f.due_at, (f.owner_user_id IS NOT NULL OR f.owner_team IS NOT NULL) AS owned, f.location, f.details,
               (k.cve_id IS NOT NULL) AS kev, (k.ransomware_use = 'Known') AS kev_rw
        FROM findings f LEFT JOIN kev k ON k.cve_id = f.cve_id
        WHERE f.tenant_id = :t AND f.status = ANY(:s)"""), {"t": tenant_id, "s": list(ACTIVE) + ["accepted_risk"]}).all()
    findings = [F(str(r.id), r.title, r.rule_id, r.category, r.severity, r.confidence, r.status, r.vuln_status, r.cve_id, r.source_engine,
                  bool(r.kev or (r.details or {}).get("kev")), bool(r.kev_rw), r.due_at, bool(r.owned), r.location, r.details or {})
                for r in rows]
    return Inputs(findings, coverage(db, tenant_id, now), _freshest(db, tenant_id))


def _freshest(db, tenant_id) -> datetime | None:
    return db.scalar(select(func.max(Scan.finished_at)).where(Scan.tenant_id == tenant_id, Scan.status == "completed"))


def coverage(db, tenant_id: uuid.UUID, now: datetime) -> dict[str, Coverage]:
    targets = {str(t) for t in db.scalars(select(ScopeTarget.id).where(ScopeTarget.status == "verified")).all()}
    scans = db.execute(select(Scan.profile, Scan.options, Scan.target_ids, Scan.finished_at).where(
        Scan.tenant_id == tenant_id, Scan.status == "completed", Scan.finished_at >= now - timedelta(days=180))).all()

    def by_stage(pred, label: str) -> Coverage:
        if not targets:
            return Coverage("no_data", 0.0, "No verified scope targets.")
        covered, last, older = set(), None, None
        for profile, options, tids, fin in scans:
            if profile not in profiles.PROFILES or not pred(profiles.resolve(profile, options or {})):
                continue
            if fin >= now - timedelta(days=FRESH_DAYS):
                covered |= {str(t) for t in tids} & targets
                last = max(last or fin, fin)
            else:
                older = max(older or fin, fin)
        if covered:
            frac = len(covered) / len(targets)
            return Coverage("assessed" if frac >= 0.999 else "partial", frac,
                            f"{label} of {len(covered)} of {len(targets)} verified target(s) in the last {FRESH_DAYS} days.", last)
        if older:
            return Coverage("stale", 0.0, f"Last {label.lower()} is older than {FRESH_DAYS} days; run it again.", older)
        return Coverage("no_data", 0.0, f"No {label.lower()} has been run.")

    out = {
        "asm": by_stage(lambda s: s.get("web") and s.get("ports"), "Attack-surface scan"),
        "dns-tls": by_stage(lambda s: s.get("dns") and s.get("tls"), "DNS/TLS audit"),
        "api-security": by_stage(lambda s: s.get("api"), "API discovery"),
    }
    vuln = by_stage(lambda s: s.get("software"), "Software / CVE correlation")
    kev_ok = db.scalar(text("SELECT last_success FROM intel_feeds WHERE name = 'cisa_kev'"))
    if vuln.fraction and not kev_ok:
        vuln = Coverage("no_data", 0.0, "Vulnerability intelligence feeds have not synchronised yet.")
    out["vulnerability-intel"] = vuln
    prof = db.execute(text("SELECT last_brand_run FROM tenant_threat_profile WHERE tenant_id = :t"), {"t": tenant_id}).first()
    last_brand = prof[0] if prof else None
    if last_brand and last_brand >= now - timedelta(days=8):
        out["brand"] = Coverage("assessed", 1.0, "Brand monitoring ran in the last 8 days.", last_brand)
    elif last_brand:
        out["brand"] = Coverage("stale", 0.0, "Brand monitoring has not run for more than 8 days.", last_brand)
    else:
        out["brand"] = Coverage("no_data", 0.0, "Brand monitoring has not run yet.")
    rw_ok = db.scalar(text("SELECT last_success FROM intel_feeds WHERE name = 'ransomware_live'"))
    if out["asm"].fraction and rw_ok and rw_ok >= now - timedelta(days=7):
        out["ransomware"] = Coverage(out["asm"].status, out["asm"].fraction,
                                     "Leak-site claims checked; initial-access exposure from the attack-surface assessment.", rw_ok)
    else:
        out["ransomware"] = Coverage("no_data", 0.0, "Needs a recent attack-surface assessment and ransomware intelligence.")
    any_scan = max((fin for *_, fin in scans), default=None)
    out["hygiene"] = (Coverage("assessed", 1.0, "Remediation SLA, ownership and validation state of open findings.", any_scan)
                      if any_scan and any_scan >= now - timedelta(days=90) else Coverage("no_data", 0.0, "No recent assessment."))
    return out


def weights_of(db) -> dict[str, float]:
    w = db.scalar(text("SELECT weights FROM rating_config WHERE id = 1"))
    return {k: float((w or {}).get(k, DEFAULT_WEIGHTS[k])) for k in DEFAULT_WEIGHTS}
