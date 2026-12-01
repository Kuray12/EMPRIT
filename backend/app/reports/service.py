"""Report lifecycle: queue → render in the worker → store (tenant-isolated) with integrity metadata →
optional email delivery. Schedules create reports for their period and deliver them to recipients."""
from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update

from .. import audit, branding, emailer
from ..db import scoped_tx, system_tx
from ..models import Tenant
from ..models.ops import Report, ReportSchedule, ReportTemplate, TenantBranding
from . import catalog, data, render

log = logging.getLogger("emprit.reports")
STALE = timedelta(minutes=20)


def create(db, tenant_id: uuid.UUID, *, category: str, start: datetime, end: datetime, compare: bool, sections: list[str] | None,
           options: dict | None, requested_by: uuid.UUID | None, template_id: uuid.UUID | None = None,
           schedule_id: uuid.UUID | None = None) -> Report:
    cat = catalog.CATEGORIES[category]
    secs = [s for s in (sections or cat["sections"]) if s in catalog.SECTIONS] or cat["sections"]
    title = f"{cat['name']} · {start:%d %b %Y} – {end:%d %b %Y}"
    r = Report(tenant_id=tenant_id, category=category, title=title[:200], period_start=start, period_end=end, compare=compare,
               sections=secs, options=options or {}, requested_by=requested_by, template_id=template_id, schedule_id=schedule_id)
    db.add(r)
    db.flush()
    return r


def claim_next() -> uuid.UUID | None:
    with system_tx() as db:
        db.execute(update(Report).where(Report.status == "running", Report.started_at < datetime.now(timezone.utc) - STALE)
                   .values(status="queued", started_at=None))
        r = db.scalar(select(Report).where(Report.status == "queued").order_by(Report.created_at).with_for_update(skip_locked=True).limit(1))
        if r is None:
            return None
        r.status, r.started_at = "running", datetime.now(timezone.utc)
        return r.id


def generate(report_id: uuid.UUID) -> str:
    with system_tx() as db:
        tenant_id = db.get(Report, report_id).tenant_id
    try:
        with scoped_tx("tenant", tenant_id) as db:
            r = db.get(Report, report_id)
            d = data.build(db, tenant_id, r.category, r.sections, r.period_start, r.period_end, compare=r.compare, options=r.options)
            b = db.get(TenantBranding, tenant_id)
            logo = None
            if b and b.logo_mime:
                logo = (db.scalar(select(TenantBranding.logo).where(TenantBranding.tenant_id == tenant_id)), b.logo_mime)
            ref, now = f"RPT-{r.number:06d}", datetime.now(timezone.utc)
        pdf, pages, ddigest = render.render(d, report_ref=ref, report_id=str(report_id), generated_at=now, logo=logo)
        sha = hashlib.sha256(pdf).hexdigest()
        with scoped_tx("tenant", tenant_id) as db:
            r = db.get(Report, report_id)
            r.content, r.size_bytes, r.pages, r.sha256, r.data_digest = pdf, len(pdf), pages, sha, ddigest
            r.signature = render.sign(str(report_id), str(tenant_id), sha)
            r.status, r.finished_at, r.error = "ready", datetime.now(timezone.utc), None
            audit.record_system(db, "report.generated", tenant_id=tenant_id, target_type="report", target_id=report_id,
                                metadata={"ref": ref, "category": r.category, "pages": pages, "sha256": sha})
            from ..integrations.events import emit

            emit(db, tenant_id, "report.generated", {"report": ref, "title": r.title, "pages": pages})
            schedule_id = r.schedule_id
        if schedule_id:
            deliver(report_id)
        return "ready"
    except Exception as exc:  # noqa: BLE001
        log.exception("report %s failed", report_id)
        with scoped_tx("tenant", tenant_id) as db:
            r = db.get(Report, report_id)
            r.status, r.finished_at, r.error = "failed", datetime.now(timezone.utc), f"{type(exc).__name__}: {str(exc)[:400]}"
        return "failed"


def deliver(report_id: uuid.UUID) -> dict:
    """Email a ready report to its schedule's recipients (PDF attached)."""
    with system_tx() as db:
        tenant_id = db.get(Report, report_id).tenant_id
    with scoped_tx("tenant", tenant_id) as db:
        r = db.get(Report, report_id)
        sched = db.get(ReportSchedule, r.schedule_id) if r.schedule_id else None
        recipients = sched.recipients if sched else []
        org = db.get(Tenant, tenant_id).name
        pdf = db.scalar(select(Report.content).where(Report.id == report_id))
        result: dict = {"recipients": len(recipients), "sent": 0, "at": datetime.now(timezone.utc).isoformat()}
        if not recipients:
            result["status"] = "no recipients"
        elif not emailer.configured():
            result["status"] = f"SMTP is not configured; the report is available in {branding.product_name()}"
        else:
            body = (f"The scheduled report \"{r.title}\" for {org} is attached.\n\nReport ID: RPT-{r.number:06d}\n"
                    f"SHA-256: {r.sha256}\n\nThe report is also available in {branding.product_name()} → Reports. Verify its integrity there before relying on a forwarded copy.\n")
            for to in recipients:
                if emailer.send(to, f"[{branding.product_name()}] {r.title}", body, attachments=[(f"{branding.file_prefix()}-RPT-{r.number:06d}.pdf", "application/pdf", pdf)]):
                    result["sent"] += 1
            result["status"] = "sent" if result["sent"] == len(recipients) else "partially sent"
        r.delivery = result
        audit.record_system(db, "report.delivered", tenant_id=tenant_id, target_type="report", target_id=report_id,
                            metadata={"recipients": len(recipients), "sent": result["sent"], "status": result["status"]})
        return result


def next_run(freq: str, after: datetime) -> datetime:
    base = after.replace(hour=1, minute=0, second=0, microsecond=0)
    if freq == "weekly":
        days = (7 - base.weekday()) % 7 or 7          # next Monday 01:00 UTC
        return base + timedelta(days=days)
    y, m = (base.year + 1, 1) if base.month == 12 else (base.year, base.month + 1)
    return base.replace(year=y, month=m, day=1)       # first day of next month


def run_due_schedules() -> int:
    now = datetime.now(timezone.utc)
    with system_tx() as db:
        due = db.scalars(select(ReportSchedule).where(ReportSchedule.enabled.is_(True), ReportSchedule.next_run_at <= now)
                         .with_for_update(skip_locked=True)).all()
        n = 0
        from ..models import Tenant

        for s in due:
            tenant = db.get(Tenant, s.tenant_id)
            if tenant is None or tenant.status != "active":
                s.next_run_at = next_run(s.frequency, now)   # suspended organization: no reports are generated or emailed
                continue
            tpl = db.get(ReportTemplate, s.template_id) if s.template_id else None
            create(db, s.tenant_id, category=s.category, start=now - timedelta(days=s.period_days), end=now, compare=s.compare,
                   sections=tpl.sections if tpl else None, options=tpl.options if tpl else None, requested_by=s.created_by,
                   template_id=s.template_id, schedule_id=s.id)
            s.last_run_at, s.next_run_at = now, next_run(s.frequency, now)
            n += 1
        return n


def verify(db, tenant_id: uuid.UUID, pdf: bytes) -> dict:
    sha = hashlib.sha256(pdf).hexdigest()
    r = db.scalar(select(Report).where(Report.tenant_id == tenant_id, Report.sha256 == sha))
    if r is None:
        return {"valid": False, "sha256": sha, "message": "No report of this organization matches this file. It was modified or not produced by " + branding.product_name() + " for this organization."}
    ok = r.signature == render.sign(str(r.id), str(tenant_id), sha)
    return {"valid": ok, "sha256": sha, "report": f"RPT-{r.number:06d}", "title": r.title,
            "generated_at": r.finished_at.isoformat() if r.finished_at else None,
            "message": f"The file is identical to the report generated by {branding.product_name()}." if ok else "Integrity signature mismatch."}
