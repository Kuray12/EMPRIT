"""Phase 7 API: report generation, history, download, integrity verification, templates, schedules, branding."""
from __future__ import annotations

import io
import re
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select

from ... import audit, branding, ratelimit
from ...auth.deps import actor_of, require, resolve_tenant_filter, tenant_for_write, tx
from ...auth.sessions import AuthContext
from ...models import Tenant
from ...models.ops import Report, ReportSchedule, ReportTemplate, TenantBranding
from ...permissions import P
from ...reports import catalog, service

router = APIRouter(prefix="/api/v1", tags=["reports"])
MAX_LOGO = 512 * 1024


def _nf(what: str = "Report not found.") -> HTTPException:
    return HTTPException(404, detail={"code": "not_found", "message": what})


def report_public(r: Report, tenant_name: str | None = None) -> dict:
    return {"id": str(r.id), "ref": f"RPT-{r.number:06d}", "tenant_id": str(r.tenant_id), "tenant_name": tenant_name, "category": r.category,
            "category_name": catalog.CATEGORIES[r.category]["name"], "title": r.title, "period_start": r.period_start.isoformat(),
            "period_end": r.period_end.isoformat(), "compare": r.compare, "sections": r.sections, "status": r.status, "error": r.error,
            "size_bytes": r.size_bytes, "pages": r.pages, "sha256": r.sha256, "data_digest": r.data_digest,
            "scheduled": r.schedule_id is not None, "delivery": r.delivery, "created_at": r.created_at.isoformat(),
            "finished_at": r.finished_at.isoformat() if r.finished_at else None}


@router.get("/reports/catalog")
def report_catalog(ctx: AuthContext = Depends(require(P.REPORTS_GENERATE))) -> dict:  # noqa: ARG001
    return catalog.public()


class ReportIn(BaseModel):
    category: str
    period_days: int | None = Field(default=30, ge=1, le=730)
    start: datetime | None = None
    end: datetime | None = None
    compare: bool = False
    sections: list[str] | None = Field(default=None, max_length=30)
    template_id: uuid.UUID | None = None
    max_findings: int = Field(default=40, ge=5, le=200)


def _period(body) -> tuple[datetime, datetime]:
    now = datetime.now(timezone.utc)
    if body.start and body.end:
        start, end = body.start, body.end
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        if not start < end <= now + timedelta(days=1) or end - start > timedelta(days=730):
            raise HTTPException(422, detail={"code": "invalid_period", "message": "Choose a period of at most two years that ends no later than today."})
        return start, end
    return now - timedelta(days=body.period_days or 30), now


@router.post("/reports", status_code=202)
def create_report(body: ReportIn, request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.REPORTS_GENERATE))) -> dict:
    if body.category not in catalog.CATEGORIES:
        raise HTTPException(422, detail={"code": "invalid_category", "message": "Unknown report category."})
    tid = tenant_for_write(ctx, tenant_id, request)
    ratelimit.enforce(f"reports:{tid}", 30, 3600)
    start, end = _period(body)
    with tx(ctx) as db:
        if db.get(Tenant, tid) is None:
            raise _nf("Organization not found.")
        sections, options = body.sections, {"max_findings": body.max_findings}
        if body.template_id:
            tpl = db.get(ReportTemplate, body.template_id)
            if tpl is None or tpl.tenant_id != tid:
                raise _nf("Template not found.")
            sections, options = tpl.sections, {**tpl.options, **options}
        r = service.create(db, tid, category=body.category, start=start, end=end, compare=body.compare, sections=sections,
                           options=options, requested_by=ctx.user_id, template_id=body.template_id)
        audit.record(db, actor_of(ctx, request), "report.requested", tenant_id=tid, target_type="report", target_id=r.id,
                     metadata={"category": body.category, "start": start.isoformat(), "end": end.isoformat(), "compare": body.compare})
        return report_public(r)


@router.get("/reports")
def list_reports(request: Request, tenant_id: uuid.UUID | None = None, limit: int = Query(default=50, ge=1, le=200),
                 ctx: AuthContext = Depends(require(P.REPORTS_DOWNLOAD))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        stmt = select(Report, Tenant.name).join(Tenant, Tenant.id == Report.tenant_id)
        if tf:
            stmt = stmt.where(Report.tenant_id == tf)
        rows = db.execute(stmt.order_by(Report.created_at.desc()).limit(limit)).all()
        return {"items": [report_public(r, n) for r, n in rows]}


@router.get("/reports/{report_id}")
def get_report(report_id: uuid.UUID, ctx: AuthContext = Depends(require(P.REPORTS_DOWNLOAD))) -> dict:
    with tx(ctx) as db:
        r = db.get(Report, report_id)
        if r is None:
            raise _nf()
        return report_public(r)


@router.get("/reports/{report_id}/download")
def download(report_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.REPORTS_DOWNLOAD))) -> Response:
    with tx(ctx) as db:
        r = db.get(Report, report_id)
        if r is None:
            raise _nf()
        if r.status != "ready":
            raise HTTPException(409, detail={"code": "not_ready", "message": "The report is not ready yet."})
        pdf = db.scalar(select(Report.content).where(Report.id == report_id))
        audit.record(db, actor_of(ctx, request), "report.downloaded", tenant_id=r.tenant_id, target_type="report", target_id=r.id,
                     metadata={"ref": f"RPT-{r.number:06d}", "sha256": r.sha256})
        name = f"{branding.file_prefix()}-RPT-{r.number:06d}-{r.category}.pdf"
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store", "X-Report-SHA256": r.sha256 or ""})


@router.post("/reports/verify")
async def verify(request: Request, file: UploadFile = File(...), tenant_id: uuid.UUID | None = None,
                 ctx: AuthContext = Depends(require(P.REPORTS_GENERATE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    data = await file.read(30 * 1024 * 1024 + 1)
    if len(data) > 30 * 1024 * 1024:
        raise HTTPException(413, detail={"code": "too_large", "message": "File too large."})
    with tx(ctx) as db:
        res = service.verify(db, tid, data)
        audit.record(db, actor_of(ctx, request), "report.verified", tenant_id=tid, target_type="report",
                     metadata={"valid": res["valid"], "sha256": res["sha256"], "report": res.get("report")})
        return res


# ------------------------------------------------------------------ templates
class TemplateIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    category: str
    sections: list[str] = Field(min_length=1, max_length=30)
    max_findings: int = Field(default=40, ge=5, le=200)


@router.get("/report-templates")
def templates(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.REPORTS_GENERATE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        rows = db.scalars(select(ReportTemplate).where(ReportTemplate.tenant_id == tid).order_by(ReportTemplate.name)).all()
        return {"items": [{"id": str(t.id), "name": t.name, "category": t.category, "sections": t.sections, "options": t.options} for t in rows]}


@router.post("/report-templates", status_code=201)
def create_template(body: TemplateIn, request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.REPORTS_GENERATE))) -> dict:
    if body.category not in catalog.CATEGORIES or any(s not in catalog.SECTIONS for s in body.sections):
        raise HTTPException(422, detail={"code": "invalid_template", "message": "Unknown category or section."})
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        if db.scalar(select(ReportTemplate.id).where(ReportTemplate.tenant_id == tid, ReportTemplate.name == body.name.strip())):
            raise HTTPException(409, detail={"code": "name_taken", "message": "A template with this name exists."})
        t = ReportTemplate(tenant_id=tid, name=body.name.strip(), category=body.category, sections=body.sections,
                           options={"max_findings": body.max_findings}, created_by=ctx.user_id)
        db.add(t)
        db.flush()
        audit.record(db, actor_of(ctx, request), "report.template_created", tenant_id=tid, target_type="report_template", target_id=t.id,
                     after={"name": t.name, "category": t.category, "sections": t.sections})
        return {"id": str(t.id), "name": t.name}


@router.delete("/report-templates/{template_id}")
def delete_template(template_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.REPORTS_GENERATE))) -> dict:
    with tx(ctx) as db:
        t = db.get(ReportTemplate, template_id)
        if t is None:
            raise _nf("Template not found.")
        audit.record(db, actor_of(ctx, request), "report.template_deleted", tenant_id=t.tenant_id, target_type="report_template",
                     target_id=t.id, before={"name": t.name})
        db.delete(t)
    return {"status": "deleted"}


# ------------------------------------------------------------------ schedules
class ScheduleIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    category: str
    template_id: uuid.UUID | None = None
    period_days: int = Field(default=30)
    frequency: str = Field(default="monthly", pattern="^(weekly|monthly)$")
    compare: bool = True
    recipients: list[EmailStr] = Field(default_factory=list, max_length=20)
    enabled: bool = True


def schedule_public(s: ReportSchedule) -> dict:
    return {"id": str(s.id), "name": s.name, "category": s.category, "category_name": catalog.CATEGORIES[s.category]["name"],
            "template_id": str(s.template_id) if s.template_id else None, "period_days": s.period_days, "frequency": s.frequency,
            "compare": s.compare, "recipients": s.recipients, "enabled": s.enabled, "next_run_at": s.next_run_at.isoformat(),
            "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None}


@router.get("/report-schedules")
def schedules(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.REPORTS_GENERATE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        return {"items": [schedule_public(s) for s in db.scalars(select(ReportSchedule).where(ReportSchedule.tenant_id == tid)
                                                                 .order_by(ReportSchedule.name)).all()]}


@router.post("/report-schedules", status_code=201)
def create_schedule(body: ScheduleIn, request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.SCHEDULES_MANAGE))) -> dict:
    if body.category not in catalog.CATEGORIES or body.period_days not in (7, 30, 90):
        raise HTTPException(422, detail={"code": "invalid_schedule", "message": "Unknown category or period (7, 30 or 90 days)."})
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        if body.template_id:
            tpl = db.get(ReportTemplate, body.template_id)
            if tpl is None or tpl.tenant_id != tid:
                raise _nf("Template not found.")
        s = ReportSchedule(tenant_id=tid, name=body.name.strip(), category=body.category, template_id=body.template_id,
                           period_days=body.period_days, frequency=body.frequency, compare=body.compare,
                           recipients=[str(e).lower() for e in body.recipients], enabled=body.enabled,
                           next_run_at=service.next_run(body.frequency, datetime.now(timezone.utc)), created_by=ctx.user_id)
        db.add(s)
        db.flush()
        audit.record(db, actor_of(ctx, request), "report.schedule_created", tenant_id=tid, target_type="report_schedule", target_id=s.id,
                     after={k: v for k, v in schedule_public(s).items() if k != "id"})
        return schedule_public(s)


@router.delete("/report-schedules/{schedule_id}")
def delete_schedule(schedule_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.SCHEDULES_MANAGE))) -> dict:
    with tx(ctx) as db:
        s = db.get(ReportSchedule, schedule_id)
        if s is None:
            raise _nf("Schedule not found.")
        audit.record(db, actor_of(ctx, request), "report.schedule_deleted", tenant_id=s.tenant_id, target_type="report_schedule",
                     target_id=s.id, before={"name": s.name})
        db.delete(s)
    return {"status": "deleted"}


# ------------------------------------------------------------------ branding
class BrandingIn(BaseModel):
    # No control characters or backslashes: these values reach PDF page margins (CSS strings, also
    # escaped at render time with css_string) and must stay plain text.
    display_name: str | None = Field(default=None, max_length=200, pattern=r"^[^\x00-\x1f\x7f\\]*$")
    accent_color: str | None = Field(default=None, pattern="^#[0-9a-fA-F]{6}$")
    footer_text: str | None = Field(default=None, max_length=300, pattern=r"^[^\x00-\x1f\x7f\\]*$")


def branding_public(b: TenantBranding | None, tid: uuid.UUID) -> dict:
    return {"tenant_id": str(tid), "display_name": b.display_name if b else None, "accent_color": b.accent_color if b else None,
            "footer_text": b.footer_text if b else None, "has_logo": bool(b and b.logo_mime)}


@router.get("/report-branding")
def get_branding(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.REPORTS_GENERATE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        return branding_public(db.get(TenantBranding, tid), tid)


@router.put("/report-branding")
def put_branding(body: BrandingIn, request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.SCOPE_MANAGE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        b = db.get(TenantBranding, tid)
        before = branding_public(b, tid)
        if b is None:
            b = TenantBranding(tenant_id=tid)
            db.add(b)
        b.display_name = (body.display_name or "").strip() or None
        b.accent_color = body.accent_color
        b.footer_text = (body.footer_text or "").strip() or None
        b.updated_by = ctx.user_id
        db.flush()
        after = branding_public(b, tid)
        audit.record(db, actor_of(ctx, request), "report.branding_updated", tenant_id=tid, target_type="report_branding", target_id=tid,
                     before=before, after=after)
        return after


@router.post("/report-branding/logo")
async def upload_logo(request: Request, file: UploadFile = File(...), tenant_id: uuid.UUID | None = None,
                      ctx: AuthContext = Depends(require(P.SCOPE_MANAGE))) -> dict:
    """Logos are re-encoded to PNG (strips metadata and anything that is not image data)."""
    from PIL import Image, UnidentifiedImageError

    tid = tenant_for_write(ctx, tenant_id, request)
    raw = await file.read(MAX_LOGO + 1)
    if len(raw) > MAX_LOGO:
        raise HTTPException(413, detail={"code": "too_large", "message": "Logo must be at most 512 KB."})
    try:
        Image.MAX_IMAGE_PIXELS = 25_000_000
        im = Image.open(io.BytesIO(raw))
        if im.format not in ("PNG", "JPEG"):
            raise HTTPException(422, detail={"code": "invalid_image", "message": "Use a PNG or JPEG image."})
        im.thumbnail((800, 400))
        out = io.BytesIO()
        im.convert("RGBA").save(out, "PNG", optimize=True)
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise HTTPException(422, detail={"code": "invalid_image", "message": "The file is not a valid PNG or JPEG image."}) from exc
    with tx(ctx) as db:
        b = db.get(TenantBranding, tid)
        if b is None:
            b = TenantBranding(tenant_id=tid)
            db.add(b)
        b.logo, b.logo_mime, b.updated_by = out.getvalue(), "image/png", ctx.user_id
        audit.record(db, actor_of(ctx, request), "report.logo_updated", tenant_id=tid, target_type="report_branding", target_id=tid,
                     metadata={"bytes": len(out.getvalue())})
    return {"status": "uploaded"}


@router.delete("/report-branding/logo")
def delete_logo(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.SCOPE_MANAGE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        b = db.get(TenantBranding, tid)
        if b is not None:
            b.logo, b.logo_mime = None, None
            audit.record(db, actor_of(ctx, request), "report.logo_removed", tenant_id=tid, target_type="report_branding", target_id=tid)
    return {"status": "removed"}


@router.get("/report-branding/logo")
def get_logo(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.REPORTS_GENERATE))) -> Response:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        raw = db.scalar(select(TenantBranding.logo).where(TenantBranding.tenant_id == tid))
    if not raw:
        raise _nf("No logo.")
    return Response(raw, media_type="image/png", headers={"Cache-Control": "no-store"})
