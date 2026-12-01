"""Scan-time software identification, banner collection, CVE correlation and Nuclei result mapping."""
from __future__ import annotations

import socket
import ssl
import uuid
from datetime import datetime, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..intel import feeds
from ..intel.correlate import cve_meta
from ..intel.products import Identified
from ..models.asm import Asset
from ..models.intel import Cve, Epss, IntelProductSync, Kev, Software
from .checks import Observation

BANNER_PORTS = {21, 22, 25, 110, 143, 587, 2222}


def grab_banner(ip: str, port: int, timeout: float = 3.0) -> str | None:
    """Read the greeting a service volunteers on connect. Nothing is sent."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(512)
    except (OSError, ssl.SSLError):
        return None
    text = data.decode("utf-8", "replace").strip()
    return text.splitlines()[0][:300] if text else None


def upsert_software(db: Session, tenant_id: uuid.UUID, scan_id: uuid.UUID, asset_id: uuid.UUID, items: list[Identified],
                    examined_sources: set[str] | None = None) -> list[tuple[str, str]]:
    """Record identified software. A previously recorded product is marked removed only if the source
    that identified it was examined in this run (a profile without portal checks must not 'remove' a
    product that was identified from its login portal)."""
    now = datetime.now(timezone.utc)
    seen = []
    for it in items:
        vendor, product = it.product.cpes[0]
        row = db.scalar(select(Software).where(Software.asset_id == asset_id, Software.vendor == vendor, Software.product == product).with_for_update())
        if row is None:
            row = Software(tenant_id=tenant_id, asset_id=asset_id, vendor=vendor, product=product, display_name=it.product.display,
                           version=it.version, source=it.source, raw=it.raw, backport_hint=it.backport_hint, first_seen=now)
            db.add(row)
        else:
            row.version = it.version or row.version
            row.source, row.raw, row.backport_hint, row.status = it.source, it.raw, it.backport_hint, "active"
        row.last_seen, row.last_scan_id = now, scan_id
        seen.append((vendor, product))
    for row in db.scalars(select(Software).where(Software.asset_id == asset_id, Software.status == "active")).all():
        if (row.vendor, row.product) not in seen and (examined_sources is None or row.source in examined_sources):
            row.status = "removed"
    return seen


def ensure_product_intel(products: set[tuple[str, str]], *, max_products: int = 6) -> tuple[int, list[str]]:
    """Fetch NVD data for products not synced in the last 7 days (bounded per scan; the hourly
    intelligence job covers the rest)."""
    from ..db import system_tx

    with system_tx() as db:
        fresh = {(r.vendor, r.product) for r in db.scalars(select(IntelProductSync)).all()
                 if (datetime.now(timezone.utc) - r.synced_at).days < 7}
    todo = [p for p in sorted(products) if p not in fresh][:max_products]
    if not todo:
        return 0, []
    with httpx.Client(headers={"User-Agent": feeds.UA}, timeout=60) as client:
        n = feeds.sync_products(feeds.Nvd(client), todo, max_products=max_products)
    return n, [f"{v}:{p}" for v, p in todo]


def nuclei_observations(db: Session, rows: list[dict], web_assets: dict[str, Asset]) -> tuple[list[Observation], list[str]]:
    """Map Nuclei JSONL results. CVE templates confirm the CVE on that asset (active, non-destructive
    verification); other templates become template-backed findings. Extracted values are never stored."""
    obs: list[Observation] = []
    missing_cves: list[str] = []
    for r in rows:
        info = r.get("info") or {}
        matched = str(r.get("matched-at") or r.get("host") or "")
        asset = next((a for origin, a in web_assets.items() if matched.startswith(origin)), None)
        if asset is None:
            continue
        cls = info.get("classification") or {}
        cve_ids = [c.upper() for c in (cls.get("cve-id") or []) if str(c).upper().startswith("CVE-")]
        ev = {"template": r.get("template-id"), "template_name": info.get("name"), "matched_at": matched,
              "matcher": r.get("matcher-name"), "extracted_values": len(r.get("extracted-results") or []),
              "note": "Active non-destructive verification by a Nuclei template. Response bodies and extracted values are not stored."}
        if cve_ids:
            cve_id = cve_ids[0]
            cve = db.get(Cve, cve_id)
            if cve is None:
                missing_cves.append(cve_id)
                continue
            meta = cve_meta(cve, kev=db.get(Kev, cve_id), epss=db.get(Epss, cve_id), asset=asset, vuln_status="confirmed_vulnerable",
                            confidence="confirmed", product_display=info.get("name") or cve_id, version=None,
                            matched="verified by active check", source="nuclei", raw=r.get("template-id"), backport=False,
                            engine="nuclei", extra={"template": r.get("template-id")})
            obs.append(Observation("cve", asset.kind, asset.value, f"{asset.value}#{cve_id}", "fail", ev, "nuclei", meta=meta))
        else:
            sev = (info.get("severity") or "medium").lower()
            sev = sev if sev in ("critical", "high", "medium", "low", "info") else "medium"
            base = {"critical": 95, "high": 75, "medium": 50, "low": 25, "info": 5}[sev]
            meta = {"title": (info.get("name") or r.get("template-id") or "Nuclei finding")[:300], "category": "web",
                    "severity": sev, "confidence": "firm", "risk_score": base - 5, "source_engine": "nuclei",
                    "details": {"template": r.get("template-id"), "description": info.get("description"),
                                "remediation": info.get("remediation"), "references": (info.get("reference") or [])[:10],
                                "tags": info.get("tags"), "cwe": cls.get("cwe-id")}}
            obs.append(Observation(f"nuclei.{r.get('template-id')}"[:64], asset.kind, asset.value, f"{matched}#{r.get('template-id')}",
                                   "fail", ev, "nuclei", meta=meta))
    return obs, missing_cves
