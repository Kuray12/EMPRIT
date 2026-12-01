"""HTML/CSS → PDF with WeasyPrint. Charts are inline SVG generated here (no JavaScript, no remote
resources: WeasyPrint is given a URL fetcher that refuses everything except embedded data)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

from ..config import get_settings

HERE = Path(__file__).parent
SEV_COLOR = {"critical": "#c9353b", "high": "#e07a2f", "medium": "#d6a72a", "low": "#3d7fd6", "info": "#8a96a3"}
_env = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=select_autoescape(["html", "j2"]), trim_blocks=True, lstrip_blocks=True)


def _fmt_dt(v, with_time: bool = True) -> str:
    if v is None:
        return "—"
    if isinstance(v, str):
        try:
            v = datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return v
    return v.astimezone(timezone.utc).strftime("%d %b %Y %H:%M UTC" if with_time else "%d %b %Y")


def _json(v, limit: int = 2500) -> str:
    s = json.dumps(v, indent=2, default=str, ensure_ascii=False)
    return s if len(s) <= limit else s[:limit] + "\n… (truncated; full evidence is kept in EMPRIT)"


def css_string(v) -> Markup:
    """Escape a value for use inside a double-quoted CSS string (e.g. @page margin-box content).
    HTML autoescaping does not neutralise CSS string terminators such as newlines or backslashes, so
    everything outside a conservative set is emitted as a CSS hex escape."""
    return Markup("".join(c if (c.isalnum() or c in " .,:·-/()") else "\\%x " % ord(c) for c in str(v if v is not None else "")))


def platform_brand() -> tuple[str, str]:
    """(product name, logo data URI) for PDF output: the white-label brand when configured."""
    from .. import branding

    lg = branding.logo()
    logo = _data_uri(*lg) if lg else _data_uri((HERE / "assets" / "emprit-logo-full.png").read_bytes(), "image/png")
    return branding.product_name(), logo


_env.filters["dt"] = _fmt_dt
_env.filters["css_string"] = css_string
_env.filters["d"] = lambda v: _fmt_dt(v, False)
_env.filters["pretty"] = _json
_env.filters["sevcolor"] = lambda s: SEV_COLOR.get(s or "", "#8a96a3")


# ------------------------------------------------------------------ charts (inline SVG)
def bar_chart(rows: list[tuple[str, float, str]], *, width: int = 520, unit: str = "") -> Markup:
    """Horizontal bars: (label, value, colour)."""
    if not rows:
        return Markup("")
    h_row, label_w, pad = 20, 170, 4
    vmax = max((v for _, v, _ in rows), default=0) or 1
    bar_w = width - label_w - 50
    height = len(rows) * h_row + pad
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="100%" preserveAspectRatio="xMinYMin meet">']
    for i, (label, v, color) in enumerate(rows):
        y = i * h_row + pad
        w = max(1.5, bar_w * v / vmax) if v else 0
        text = str(label)
        text = text if len(text) <= 28 else text[:27] + "…"
        parts.append(f'<text x="0" y="{y + 11}" font-family="Inter, DejaVu Sans, sans-serif" font-size="10" fill="#1b2430">{escape(text)}</text>')
        parts.append(f'<rect x="{label_w}" y="{y + 2}" width="{bar_w}" height="11" fill="#eef1f4"/>')
        if w:
            parts.append(f'<rect x="{label_w}" y="{y + 2}" width="{w:.1f}" height="11" fill="{color}"/>')
        parts.append(f'<text x="{label_w + bar_w + 8}" y="{y + 11}" font-family="Inter, DejaVu Sans, sans-serif" font-size="10" font-weight="600" fill="#1b2430">{v:g}{unit}</text>')
    parts.append("</svg>")
    return Markup("".join(parts))


def trend_chart(points: list[tuple[datetime, int]], start: datetime, end: datetime, *, width: int = 520, height: int = 170,
                accent: str = "#127d98") -> Markup:
    if not points:
        return Markup("")
    L, R, T, B = 30, 8, 8, 22
    t0, t1 = start.timestamp(), end.timestamp()

    def x(t: datetime) -> float:
        return L + (t.timestamp() - t0) / max(1, t1 - t0) * (width - L - R)

    def y(s: float) -> float:
        return T + (1 - s / 100) * (height - T - B)
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="100%" preserveAspectRatio="xMinYMin meet">']
    for g in (0, 50, 60, 70, 80, 90, 100):
        parts.append(f'<line x1="{L}" x2="{width - R}" y1="{y(g):.1f}" y2="{y(g):.1f}" stroke="#e3e7eb" stroke-width="0.8"/>')
        parts.append(f'<text x="{L - 5}" y="{y(g) + 3:.1f}" font-family="DejaVu Sans Mono, monospace" font-size="8" fill="#8a96a3" text-anchor="end">{g}</text>')
    d = ""
    for i, (t, s) in enumerate(points):
        nxt = points[i + 1][0] if i + 1 < len(points) else end
        d += f"{'M' if not d else 'L'}{x(t):.1f},{y(s):.1f} L{x(nxt):.1f},{y(s):.1f} "
    parts.append(f'<path d="{d}" fill="none" stroke="{accent}" stroke-width="1.8"/>')
    for t, s in points:
        parts.append(f'<circle cx="{x(t):.1f}" cy="{y(s):.1f}" r="2" fill="{accent}"/>')
    for frac in (0, 0.5, 1):
        t = datetime.fromtimestamp(t0 + (t1 - t0) * frac, tz=timezone.utc)
        parts.append(f'<text x="{L + frac * (width - L - R):.1f}" y="{height - 6}" font-family="DejaVu Sans Mono, monospace" font-size="8" fill="#8a96a3" text-anchor="{["start", "middle", "end"][int(frac * 2)]}">'
                     f'{t.strftime("%d %b")}</text>')
    parts.append("</svg>")
    return Markup("".join(parts))


def _data_uri(raw: bytes, mime: str) -> str:
    return f"data:{mime};base64,{base64.b64encode(raw).decode()}"


def _deny_fetch():
    """URL fetcher that only resolves embedded ``data:`` resources: report content can never make
    WeasyPrint read local files or contact the network."""
    from weasyprint.urls import URLFetcher

    return URLFetcher(allowed_protocols={"data"}, allow_redirects=False, timeout=2, fail_on_errors=False)


def digest(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()


def sign(report_id: str, tenant_id: str, sha256: str) -> str:
    key = hashlib.sha256(("emprit-report-integrity|" + get_settings().secret_key).encode()).digest()
    return hmac.new(key, f"{report_id}|{tenant_id}|{sha256}".encode(), hashlib.sha256).hexdigest()


def render(data: dict, *, report_ref: str, report_id: str, generated_at: datetime, logo: tuple[bytes, str] | None) -> tuple[bytes, int, str]:
    from weasyprint import HTML

    ddigest = digest({k: v for k, v in data.items() if k not in ("section_names",)})
    sev_rows = [(s.capitalize(), data["open"]["by_severity"][s], SEV_COLOR[s]) for s in ("critical", "high", "medium", "low", "info")]
    cat_rows = [(c, n, data["branding"]["accent"]) for c, n in list(data["open"]["by_category"].items())[:8]]
    charts = {"severity": bar_chart(sev_rows), "category": bar_chart(cat_rows)}
    r = data.get("rating")
    if r:
        charts["trend"] = trend_chart(r["trend"], data["period"]["start"], data["period"]["end"], accent=data["branding"]["accent"])
        charts["modules"] = bar_chart([(m["name"], round(m["score"]), "#2f9e6a" if m["score"] >= 80 else "#d6a72a" if m["score"] >= 60 else "#c9353b")
                                       for m in r["modules"] if m.get("score") is not None])
    if data.get("ransomware"):
        charts["rw_sector"] = bar_chart([(x["group"], x["claims"], "#c9353b") for x in data["ransomware"]["sector"]["top_groups"][:8]])
        charts["rw_trend"] = bar_chart([(t["month"], t["sector"] if data["ransomware"]["sector"]["name"] else t["total"], "#8a96a3")
                                        for t in data["ransomware"]["trend"][-12:]])
    product, emprit_logo = platform_brand()
    html = _env.get_template("report.html.j2").render(product=product,
        d=data, ref=report_ref, report_id=report_id, generated_at=generated_at, charts=charts, data_digest=ddigest,
        org_logo=_data_uri(*logo) if logo else None, emprit_logo=emprit_logo, version=_version())
    doc = HTML(string=html, url_fetcher=_deny_fetch()).render()
    pdf = doc.write_pdf()
    return pdf, len(doc.pages), ddigest


def _version() -> str:
    from .. import __version__

    return __version__
