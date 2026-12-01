"""Security gap analysis and improvement plan (spec §6.H, §16).

SECURITY GAP ANALYSIS → RECOMMENDATION → PRIORITIZATION → REMEDIATION PLAN → VALIDATION → SCORE IMPROVEMENT

Gaps come from (a) findings that still carry risk, grouped into one remediation action per issue type
(per product for CVEs), and (b) missing or stale assessment coverage. Each recommendation keeps the
finding ids it was created for; progress is the share of those findings verified as fixed, so progress
also only moves through validated outcomes. Rating impact is a simulation (the rating recalculated as if
the action were completed), never a promise.
"""
from __future__ import annotations

import hashlib
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from ..models.asm import Finding
from ..models.posture import ImprovementItem
from ..scanning.rules import RULES
from . import rating

HORIZON_DAYS = {"0-7": 7, "8-30": 30, "31-60": 60, "61-90": 90}
HORIZON_LABEL = {"0-7": "Critical actions", "8-30": "High-priority remediation", "31-60": "Security hardening",
                 "61-90": "Security hygiene and optimisation"}
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
TEAM = {"web": "Web / application team", "api": "Web / application team", "network": "Infrastructure / network team",
        "cloud": "Cloud / infrastructure team", "tls": "Infrastructure (PKI / web servers)", "dns": "Infrastructure (DNS)",
        "email": "Infrastructure (email / DNS)", "vulnerability": "IT operations / patch management",
        "brand": "Security / legal (brand protection)", "ransomware": "Security operations / incident response"}
EFFORT = {"web": "Low — configuration change", "api": "Medium — application change", "network": "Medium — firewall or service change",
          "cloud": "Medium — cloud configuration change", "tls": "Low — certificate / TLS configuration", "dns": "Low — DNS records",
          "email": "Low — DNS records (SPF/DKIM/DMARC)", "vulnerability": "Medium — patch and maintenance window",
          "brand": "External — registrar / host take-down", "ransomware": "High — incident-response investigation"}


def _horizon(fs: list[rating.F]) -> str:
    top = max(SEV_RANK.get(f.severity, 0) for f in fs)
    if top >= 4 or any(f.kev for f in fs) or any(f.rule_id == "ransomware.leak_site_claim" for f in fs):
        return "0-7"
    return {3: "8-30", 2: "31-60"}.get(top, "61-90")


def _group_key(f: rating.F) -> tuple[str, str]:
    if f.cve_id and f.source_engine != "nuclei":
        product = (f.details or {}).get("product") or "software"
        return f"cve:{product}", product
    return f"rule:{f.rule_id}", f.rule_id


def _content(kind_key: str, label: str, fs: list[rating.F]) -> dict:
    f0 = fs[0]
    locations = sorted({f.location.split("#", 1)[0] for f in fs})   # CVE findings are 'asset#CVE-…': count assets
    sev = max(fs, key=lambda f: SEV_RANK.get(f.severity, 0)).severity
    cat = f0.category
    rule = RULES.get(f0.rule_id)
    if kind_key.startswith("cve:"):
        cves = sorted({f.cve_id for f in fs if f.cve_id})
        kev = sum(1 for f in fs if f.kev)
        weak = sum(1 for f in fs if f.vuln_status == "needs_verification")
        title = f"Patch or verify {label} ({len(cves)} CVE{'s' if len(cves) != 1 else ''})"
        issue = (f"{label} on {len(locations)} location(s) matches {len(cves)} CVE(s)" + (f", {kev} known exploited (CISA KEV)" if kev else "")
                 + (f"; {weak} need version verification" if weak else "") + ".")
        impact = "Exploitation of internet-facing software can give attackers initial access, data theft or ransomware deployment."
        steps = [f"Identify the exact installed version of {label} on each listed asset.",
                 "Upgrade to a vendor release outside the affected ranges, prioritising CVEs in CISA KEV.",
                 "Where the version string comes from a distribution package, check the distribution's security tracker for back-ported fixes.",
                 "Until patched, restrict exposure (allow-list / VPN) of the affected service."]
        validation = "Resolve & Revalidate re-fingerprints the version and re-evaluates every CVE range (cve.version); hidden versions stay unresolved."
        cat = "vulnerability"
    elif rule is not None:
        title = rule.title if len(locations) == 1 else f"{rule.title} ({len(locations)} locations)"
        issue = rule.description
        impact = rule.impact
        steps = [rule.remediation, f"Quick fix: {rule.quick_fix}", f"Permanent fix: {rule.permanent_fix}"]
        validation = " ".join(rule.verification) + f" Validator: {rule.validator}."
    else:
        d = f0.details or {}
        if f0.rule_id == "brand.lookalike_domain":
            title = f"Take down look-alike domain{'s' if len(fs) > 1 else ''} ({len(fs)})"
            issue = "Registered domains imitate your brand: " + ", ".join(sorted(f.location for f in fs)[:5])
            impact = "Phishing of staff and customers, invoice fraud and reputational damage."
            steps = ["Review each domain in Brand Monitoring and record the decision.", "Request take-down from the registrar and hosting provider (abuse contacts are shown).",
                     "Block the domains at the mail gateway, proxy and DNS resolver meanwhile."]
            validation = "Resolved automatically when the domain no longer exists in DNS (brand.lookalike)."
        elif f0.rule_id == "ransomware.leak_site_claim":
            title = "Investigate ransomware leak-site claim"
            issue = f"{d.get('group')} published a claim naming '{d.get('victim')}'."
            impact = "Possible data theft and extortion; notification duties if confirmed."
            steps = ["Start the incident-response procedure and preserve evidence.", "Review access logs, EDR telemetry and outbound transfers for the claimed period.",
                     "Record the outcome on the finding (false positive with reasoning, or incident reference)."]
            validation = "Not technically verifiable; closed by the documented investigation outcome."
        else:
            title = f0.title
            issue = d.get("description") or f0.title
            impact = "See the finding details."
            steps = [d.get("remediation") or "Apply the remediation described in the finding."]
            validation = "Resolve & Revalidate re-runs the same check."
    return {"title": title[:300], "issue": issue, "category": cat, "severity": sev, "locations": locations[:20], "location_count": len(locations),
            "business_impact": impact, "steps": [s for s in steps if s], "validation": validation,
            "effort": EFFORT.get(cat, "Medium") + (f" × {len(locations)} locations" if len(locations) > 1 else ""),
            "team": TEAM.get(cat, "Security team")}


COVERAGE_ACTIONS = {
    "asm": ("Run a Full Security Audit on every verified target", "Infrastructure / security team", "Low — schedule a scan"),
    "dns-tls": ("Run a DNS and TLS audit", "Infrastructure (DNS / PKI)", "Low — schedule a scan"),
    "api-security": ("Run an API Security Audit (or a Full Security Audit)", "Security team", "Low — schedule a scan"),
    "vulnerability-intel": ("Enable software / CVE correlation (Full Security Audit or Vulnerability Assessment)", "Security team", "Low — schedule a scan"),
    "brand": ("Enable and run brand monitoring", "Security team", "Low — configure the threat profile"),
    "ransomware": ("Keep the attack-surface assessment current so ransomware readiness can be measured", "Security team", "Low — schedule a scan"),
}


def refresh(db, tenant_id: uuid.UUID, inp: rating.Inputs, weights: dict, current: dict) -> dict:
    now = datetime.now(timezone.utc)
    groups: dict[str, list[rating.F]] = defaultdict(list)
    labels: dict[str, str] = {}
    for f in inp.findings:
        if f.status == "false_positive" or rating.penalty(f) <= 0:
            continue
        k, label = _group_key(f)
        groups[k].append(f)
        labels[k] = label
    base = current["effective"]
    existing = {i.key: i for i in db.scalars(select(ImprovementItem).where(ImprovementItem.tenant_id == tenant_id)).all()}
    seen: set[str] = set()
    for k, fs in groups.items():
        key = f"f:{hashlib.sha1(k.encode(), usedforsecurity=False).hexdigest()[:20]}"   # grouping key, not a security hash
        seen.add(key)
        active = [f for f in fs if f.status != "accepted_risk"]
        sim = rating.calculate(inp, weights, exclude={f.id for f in fs})
        new = sim["effective"]
        impact = round(max(0.0, new - base), 1) if base is not None and new is not None else None
        content = _content(k, labels[k], fs)
        horizon = _horizon(fs)
        priority = min(999, int(SEV_RANK.get(content["severity"], 0) * 100 + (impact or 0) * 10 + len(fs)))
        item = existing.get(key)
        if item is None:
            item = ImprovementItem(tenant_id=tenant_id, key=key, kind="finding", module=rating.module_of(fs[0]), created_at=now,
                                   due_at=now + timedelta(days=HORIZON_DAYS[horizon]), finding_ids=[])
            db.add(item)
        elif item.status == "done":  # issue came back: reopen the recommendation
            item.completed_at = None
            item.due_at = now + timedelta(days=HORIZON_DAYS[horizon])
        item.title, item.issue, item.horizon, item.priority = content["title"], content["issue"], horizon, priority
        item.finding_ids = sorted({*item.finding_ids, *(uuid.UUID(f.id) for f in fs)}, key=str)
        item.est_impact = impact
        item.details = {**content, "active_findings": len(active), "accepted_findings": len(fs) - len(active),
                        "kev": sum(1 for f in fs if f.kev), "simulated_score": round(new) if new is not None else None}
        item.status = "accepted" if not active else ("in_progress" if len(item.finding_ids) > len(fs) else "open")
    # coverage gaps
    for mod, (title, team, effort) in COVERAGE_ACTIONS.items():
        cov = inp.coverage.get(mod)
        key = f"c:{mod}"
        if cov is None or cov.status == "assessed":
            continue
        seen.add(key)
        override = {mod: rating.Coverage("assessed", 1.0, "simulated")}
        if mod in ("asm",):
            override["ransomware"] = rating.Coverage("assessed", 1.0, "simulated")
        sim = rating.calculate(inp, weights, coverage_override=override)
        item = existing.get(key)
        if item is None:
            item = ImprovementItem(tenant_id=tenant_id, key=key, kind="coverage", module=mod, created_at=now,
                                   due_at=now + timedelta(days=30), finding_ids=[])
            db.add(item)
        item.title = title
        item.issue = f"{rating.MODULE_NAME[mod]}: {cov.note}"
        item.horizon = "8-30"
        item.priority = 250 + int(weights.get(mod, 0))
        item.status = "open" if cov.status in ("no_data", "stale") else "in_progress"
        item.completed_at = None
        item.est_impact = None
        item.details = {"title": title, "business_impact": "Unassessed areas hide risk and keep the rating capped or N/A.",
                        "steps": [title + "."], "validation": "Done automatically when the module has current assessment data.",
                        "effort": effort, "team": team, "coverage_status": cov.status, "coverage": cov.fraction,
                        "simulated_coverage_pct": sim["coverage_pct"], "current_coverage_pct": current["coverage_pct"],
                        "simulated_score": sim["score"]}
    # items whose gap closed: done only if every linked finding is verified fixed (or the coverage gap is closed)
    for key, item in existing.items():
        if key in seen or item.status == "done":
            continue
        if item.kind == "finding" and item.finding_ids:
            statuses = dict(db.execute(select(Finding.id, Finding.status).where(Finding.id.in_(item.finding_ids))).all())
            if any(s in rating.ACTIVE for s in statuses.values()):
                continue
        item.status, item.completed_at = "done", now
        item.est_impact = None
    db.flush()
    return {"items": len(seen)}


def progress(db, item: ImprovementItem) -> dict:
    if item.kind == "coverage":
        return {"total": None, "resolved": None, "pct": 100 if item.status == "done" else 0}
    statuses = dict(db.execute(select(Finding.id, Finding.status).where(Finding.id.in_(item.finding_ids or []))).all())
    total = len(statuses)
    resolved = sum(1 for s in statuses.values() if s == "resolved")
    return {"total": total, "resolved": resolved, "pct": round(100 * resolved / total) if total else (100 if item.status == "done" else 0)}
