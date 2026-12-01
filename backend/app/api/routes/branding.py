"""White-label branding (MSSP).

Public (no session; the sign-in page needs it):  GET /api/v1/branding, GET /api/v1/branding/logo
Superadmin only (platform.settings.manage):     GET/PUT /api/v1/platform/branding,
                                                 POST/DELETE /api/v1/platform/branding/logo
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, HTTPException, Request, Response, UploadFile
from pydantic import BaseModel, Field

from ... import audit, branding
from ...auth.deps import actor_of, require, tx
from ...auth.sessions import AuthContext
from ...models.ops import PlatformAsset, PlatformSetting
from ...permissions import P

router = APIRouter(tags=["branding"])


def _public(b: dict) -> dict:
    return {"product_name": b["product_name"], "tagline": b["tagline"], "custom": b["custom"],
            "logo_url": f"/api/v1/branding/logo?v={b['logo_version']}" if b["logo_version"] else None}


@router.get("/api/v1/branding")
def public_branding(response: Response) -> dict:
    response.headers["Cache-Control"] = "no-cache"
    # always read from the database: the in-process cache is per uvicorn worker, so a change made
    # through one worker would otherwise be invisible to page loads served by another for a few seconds
    return _public(branding.get(fresh=True))


@router.get("/api/v1/branding/logo")
def public_logo() -> Response:
    lg = branding.logo()
    if lg is None:
        raise HTTPException(404, detail={"code": "not_found", "message": "No custom logo is configured."})
    content, mime = lg
    return Response(content=content, media_type=mime, headers={
        "Cache-Control": "public, max-age=300", "Content-Security-Policy": "default-src 'none'; sandbox",
        "Content-Disposition": "inline; filename=logo.png"})


class BrandingIn(BaseModel):
    product_name: str | None = Field(default=None, max_length=40)
    tagline: str | None = Field(default=None, max_length=80)


@router.get("/api/v1/platform/branding")
def get_branding(ctx: AuthContext = Depends(require(P.PLATFORM_SETTINGS))) -> dict:
    b = branding.get(fresh=True)
    return {**_public(b), "default_name": branding.DEFAULT_NAME, "default_tagline": branding.DEFAULT_TAGLINE}


@router.put("/api/v1/platform/branding")
def put_branding(body: BrandingIn, request: Request, ctx: AuthContext = Depends(require(P.PLATFORM_SETTINGS))) -> dict:
    name = (body.product_name or "").strip() or None
    tagline = body.tagline.strip() if body.tagline is not None else None
    if name is not None and not branding.valid_name(name):
        raise HTTPException(422, detail={"code": "invalid_name", "message":
                                         "Use 1-40 characters: letters, digits, spaces and . , & ' ( ) + - (must start with a letter or digit)."})
    if tagline and not branding.valid_tagline(tagline):
        raise HTTPException(422, detail={"code": "invalid_tagline", "message": "Use up to 80 letters, digits, spaces and . , & ' ( ) + / : -"})
    value = {"product_name": name, "tagline": tagline}
    with tx(ctx) as db:
        row = db.get(PlatformSetting, branding.SETTING_KEY)
        before = row.value if row else None
        if row is None:
            db.add(PlatformSetting(key=branding.SETTING_KEY, value=value, updated_by=ctx.user_id))
        else:
            row.value, row.updated_by, row.updated_at = value, ctx.user_id, datetime.now(timezone.utc)
        audit.record(db, actor_of(ctx, request), "platform.branding_updated", target_type="platform_settings",
                     target_id=branding.SETTING_KEY, before=before, after=value)
    branding.invalidate()
    return _public(branding.get(fresh=True))


@router.post("/api/v1/platform/branding/logo")
def upload_logo(request: Request, file: UploadFile = File(...), ctx: AuthContext = Depends(require(P.PLATFORM_SETTINGS))) -> dict:
    raw = file.file.read(branding.MAX_LOGO_BYTES + 1)
    try:
        png = branding.normalise_logo(raw)
    except branding.InvalidImage as exc:
        raise HTTPException(413 if len(raw) > branding.MAX_LOGO_BYTES else 422, detail={"code": "invalid_image", "message": str(exc)}) from exc
    digest = branding.sha256(png)
    with tx(ctx) as db:
        a = db.get(PlatformAsset, branding.LOGO_KEY)
        if a is None:
            db.add(PlatformAsset(key=branding.LOGO_KEY, content=png, mime="image/png", sha256=digest, updated_by=ctx.user_id))
        else:
            a.content, a.mime, a.sha256, a.updated_by, a.updated_at = png, "image/png", digest, ctx.user_id, datetime.now(timezone.utc)
        audit.record(db, actor_of(ctx, request), "platform.branding_logo_updated", target_type="platform_assets",
                     target_id=branding.LOGO_KEY, metadata={"bytes": len(png), "sha256": digest})
    branding.invalidate()
    return _public(branding.get(fresh=True))


@router.delete("/api/v1/platform/branding/logo")
def delete_logo(request: Request, ctx: AuthContext = Depends(require(P.PLATFORM_SETTINGS))) -> dict:
    with tx(ctx) as db:
        a = db.get(PlatformAsset, branding.LOGO_KEY)
        if a is not None:
            db.delete(a)
            audit.record(db, actor_of(ctx, request), "platform.branding_logo_removed", target_type="platform_assets", target_id=branding.LOGO_KEY)
    branding.invalidate()
    return _public(branding.get(fresh=True))
