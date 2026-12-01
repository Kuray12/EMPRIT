"""Platform white-label branding (MSSP): the product name, tagline and logo shown to every user,
in emails, webhook messages, authenticator labels and PDF reports. Managed by Superadmins only.

The name is restricted to a conservative character set (letters, digits, space and . , & ' ( ) + -)
so it is safe in every sink it reaches: HTML (autoescaped), CSS strings in PDF page margins (also
escaped with ``css_string``), email subjects, otpauth URIs and file names."""
from __future__ import annotations

import hashlib
import io
import re
import threading
import time
import warnings

DEFAULT_NAME = "EMPRIT"
DEFAULT_TAGLINE = "Cybersecurity Intelligence Platform"
NAME_RE = re.compile(r"^[^\W_](?:[\w .,&'()+-]{0,38}[\w.)])?$", re.UNICODE)
TAGLINE_RE = re.compile(r"^[\w .,&'()+/:-]{0,80}$", re.UNICODE)
LOGO_KEY = "branding_logo"
SETTING_KEY = "branding"
MAX_LOGO_BYTES = 512 * 1024
MAX_LOGO_PIXELS = 16_000_000
LOGO_BOX = (512, 512)

_lock = threading.Lock()
_cache: dict = {"at": 0.0, "value": None}
TTL = 10.0  # internal sinks (email, PDF, webhooks) only; the public endpoint reads fresh


def valid_name(name: str) -> bool:
    return bool(NAME_RE.fullmatch(name)) and "_" not in name


def valid_tagline(tagline: str) -> bool:
    return bool(TAGLINE_RE.fullmatch(tagline)) and "_" not in tagline


def _load() -> dict:
    from .db import system_tx
    from .models.ops import PlatformAsset, PlatformSetting

    with system_tx() as db:
        row = db.get(PlatformSetting, SETTING_KEY)
        v = row.value if row and isinstance(row.value, dict) else {}
        asset = db.get(PlatformAsset, LOGO_KEY)
        return {
            "product_name": v.get("product_name") or DEFAULT_NAME,
            "tagline": v.get("tagline") if v.get("tagline") is not None else DEFAULT_TAGLINE,
            "custom": bool(v.get("product_name")) or asset is not None,
            "logo_version": asset.sha256[:16] if asset else None,
        }


def get(fresh: bool = False) -> dict:
    """Current branding (cached for a few seconds per process; invalidate() after changes)."""
    now = time.monotonic()
    with _lock:
        if not fresh and _cache["value"] is not None and now - _cache["at"] < TTL:
            return dict(_cache["value"])
    try:
        value = _load()
    except Exception:  # noqa: BLE001 - branding must never break email/report/login paths
        value = {"product_name": DEFAULT_NAME, "tagline": DEFAULT_TAGLINE, "custom": False, "logo_version": None}
    with _lock:
        _cache.update(at=now, value=value)
    return dict(value)


def invalidate() -> None:
    with _lock:
        _cache.update(at=0.0, value=None)


def product_name() -> str:
    return get()["product_name"]


def file_prefix() -> str:
    """Product name for download/attachment file names (ASCII, no separators)."""
    s = re.sub(r"[^A-Za-z0-9]+", "-", product_name()).strip("-").upper()
    return s or DEFAULT_NAME


def logo() -> tuple[bytes, str] | None:
    from .db import system_tx
    from .models.ops import PlatformAsset

    with system_tx() as db:
        a = db.get(PlatformAsset, LOGO_KEY)
        return (bytes(a.content), a.mime) if a else None


class InvalidImage(ValueError):
    pass


def normalise_logo(raw: bytes) -> bytes:
    """Validate an uploaded PNG/JPEG and re-encode it as a bounded PNG (strips metadata and any
    non-image content). Decompression bombs are rejected before decoding."""
    from PIL import Image, UnidentifiedImageError

    if len(raw) > MAX_LOGO_BYTES:
        raise InvalidImage("Logo must be at most 512 KB.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            im = Image.open(io.BytesIO(raw))
            if im.format not in ("PNG", "JPEG"):
                raise InvalidImage("Use a PNG or JPEG image.")
            w, h = im.size
            if w * h > MAX_LOGO_PIXELS or w < 16 or h < 16:
                raise InvalidImage("Use an image between 16x16 and 4000x4000 pixels.")
            im.thumbnail(LOGO_BOX)
            out = io.BytesIO()
            im.convert("RGBA").save(out, "PNG", optimize=True)
    except InvalidImage:
        raise
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise InvalidImage("The file is not a valid PNG or JPEG image.") from exc
    return out.getvalue()


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()
