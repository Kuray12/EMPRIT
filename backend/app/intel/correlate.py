"""Correlate tenant software inventory with CVE intelligence (spec 8: asset correlation).

Classification (never 'confirmed' from version evidence):
  version in an affected range, upstream build ............ potentially_affected  (confidence firm)
  version in an affected range, distribution build ........ needs_verification    (backports likely)
  product identified without a version, CVE in CISA KEV ... needs_verification    (tentative)
  version outside every affected range ..................... pass → an open finding becomes Resolved,
                                                             vuln_status fixed_verified
  active non-destructive check (Nuclei template) matched ... confirmed_vulnerable  (see scanning.nuclei)
"""
from __future__ import annotations

import uuid
from collections import defaultdict

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from ..models.asm import Asset
from ..models.intel import Cve, CveProduct, Epss, Kev, Software
from ..scanning.checks import Observation
from ..scanning.findings_engine import apply_observations
from . import priority, versions
from .products import CATALOG


def aliases_for(vendor: str, product: str) -> tuple[tuple[str, str], ...]:
    for p in CATALOG.values():
        if (vendor, product) in p.cpes:
            return p.cpes
    return ((vendor, product),)


def _has_exploit_ref(cve: Cve) -> bool:
    return any("Exploit" in (r.get("tags") or []) for r in (cve.references or []))


def cve_meta(cve: Cve, *, kev: Kev | None, epss: Epss | None, asset: Asset, vuln_status: str, confidence: str,
             product_display: str, version: str | None, matched: str | None, source: str, raw: str | None,
             backport: bool, engine: str = "cve-correlation", extra: dict | None = None) -> dict:
    cvss = float(cve.cvss_score) if cve.cvss_score is not None else None
    severity = priority.severity_from_cvss(cve.cvss_severity, cvss, kev is not None)
    prio, factors = priority.compute(cvss=cvss, epss_percentile=float(epss.percentile) if epss else None, kev=kev is not None,
                                     exploit_reference=_has_exploit_ref(cve), internet_facing=True,
                                     criticality=asset.criticality, vuln_status=vuln_status)
    base = {"critical": 95, "high": 75, "medium": 50, "low": 25, "info": 5}[severity]
    risk = max(0, min(100, base + {"confirmed": 0, "firm": -5, "tentative": -15}[confidence]))
    summary = (cve.description or "").split(". ")[0]
    summary = summary if len(summary) <= 90 else summary[:87].rsplit(" ", 1)[0] + "…"
    return {
        "title": f"{cve.id}: {product_display}{f' {version}' if version else ''} — {summary}" if summary else f"{cve.id} in {product_display}",
        "category": "vulnerability", "severity": severity, "confidence": confidence, "risk_score": risk,
        "cve_id": cve.id, "vuln_status": vuln_status, "priority": prio, "priority_factors": factors, "source_engine": engine,
        "details": {"product": product_display, "version": version, "affected_range": matched, "identified_by": source,
                    "fingerprint": raw, "backport_hint": backport, "kev": kev is not None,
                    "epss": float(epss.score) if epss else None, "epss_percentile": float(epss.percentile) if epss else None,
                    "cvss": cvss, "cvss_version": cve.cvss_version, **(extra or {})},
    }


def correlate(db: Session, tenant_id: uuid.UUID, *, scan_id: uuid.UUID | None = None, asset_ids: list[uuid.UUID] | None = None) -> dict:
    stmt = select(Software, Asset).join(Asset, Asset.id == Software.asset_id).where(Software.status == "active", Asset.status == "active")
    if asset_ids is not None:
        stmt = stmt.where(Software.asset_id.in_(asset_ids))
    rows = db.execute(stmt).all()
    if not rows:
        return {"new": 0, "reopened": 0, "resolved": 0, "still_open": 0, "evidence": 0, "software": 0}

    pairs = {a for sw, _ in rows for a in aliases_for(sw.vendor, sw.product)}
    prod_rows = db.scalars(select(CveProduct).where(tuple_(CveProduct.vendor, CveProduct.product).in_(list(pairs)))).all()
    by_pair: dict[tuple[str, str], list[CveProduct]] = defaultdict(list)
    for r in prod_rows:
        by_pair[(r.vendor, r.product)].append(r)
    cve_ids = {r.cve_id for r in prod_rows}
    cves = {c.id: c for c in db.scalars(select(Cve).where(Cve.id.in_(cve_ids)))} if cve_ids else {}
    kevs = {k.cve_id: k for k in db.scalars(select(Kev).where(Kev.cve_id.in_(cve_ids)))} if cve_ids else {}
    epss = {e.cve_id: e for e in db.scalars(select(Epss).where(Epss.cve_id.in_(cve_ids)))} if cve_ids else {}

    observations: list[Observation] = []
    asset_ids_map: dict[tuple[str, str], uuid.UUID] = {}
    for sw, asset in rows:
        asset_ids_map[(asset.kind, asset.value)] = asset.id
        entries: dict[str, list[CveProduct]] = defaultdict(list)
        for pair in aliases_for(sw.vendor, sw.product):
            for r in by_pair.get(pair, []):
                entries[r.cve_id].append(r)
        for cve_id, ranges in entries.items():
            cve = cves.get(cve_id)
            if cve is None:
                continue
            loc = f"{asset.value}#{cve_id}"
            ev = {"asset": asset.value, "product": sw.display_name, "version": sw.version, "fingerprint": sw.raw,
                  "identified_by": sw.source, "cve": cve_id}
            if sw.version:
                match = next((r for r in ranges if versions.in_range(sw.version, exact=r.version, start_incl=r.version_start_including,
                                                                     start_excl=r.version_start_excluding, end_incl=r.version_end_including,
                                                                     end_excl=r.version_end_excluding)), None)
                if match is None:
                    observations.append(Observation("cve", asset.kind, asset.value, loc, "pass",
                                                    {**ev, "result": "version outside every affected range"}, "version",
                                                    meta={"title": cve_id, "category": "vulnerability", "severity": "info",
                                                          "confidence": "firm", "risk_score": 0, "vuln_status": "fixed_verified"}))
                    continue
                matched = versions.describe_range(exact=match.version, start_incl=match.version_start_including,
                                                  start_excl=match.version_start_excluding, end_incl=match.version_end_including,
                                                  end_excl=match.version_end_excluding)
                status, conf = ("needs_verification", "tentative") if sw.backport_hint else ("potentially_affected", "firm")
            else:
                if cve_id not in kevs:
                    continue  # product without version: only known-exploited CVEs are surfaced, as needs-verification
                matched, status, conf = "version unknown", "needs_verification", "tentative"
            meta = cve_meta(cve, kev=kevs.get(cve_id), epss=epss.get(cve_id), asset=asset, vuln_status=status, confidence=conf,
                            product_display=sw.display_name, version=sw.version, matched=matched, source=sw.source,
                            raw=sw.raw, backport=sw.backport_hint)
            observations.append(Observation("cve", asset.kind, asset.value, loc, "fail",
                                            {**ev, "affected_range": matched, "nvd_criteria": ranges[0].criteria,
                                             "classification": status}, "version", meta=meta))
    counts = apply_observations(db, tenant_id, scan_id, observations, asset_ids_map, source_engine="cve-correlation")
    counts["software"] = len(rows)
    return counts
