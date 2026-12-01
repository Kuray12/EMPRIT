"""Audit log export as PDF (spec §18): the same fields as CSV/JSON, with the chain verification result."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .render import HERE, _deny_fetch, _fmt_dt, css_string, platform_brand

_env = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=select_autoescape(["html", "j2"]))
_env.filters["dt"] = _fmt_dt
_env.filters["css_string"] = css_string
_env.filters["js"] = lambda v: "" if v in (None, {}, []) else json.dumps(v, default=str, ensure_ascii=False)[:400]


def render_audit(rows: list[dict], *, scope: str, requested_by: str, since, until, chain) -> bytes:
    from weasyprint import HTML

    product, logo = platform_brand()
    html = _env.get_template("audit.html.j2").render(product=product, rows=rows, scope=scope, requested_by=requested_by, since=since, until=until,
                                                    chain=chain, generated_at=datetime.now(timezone.utc), logo=logo)
    return HTML(string=html, url_fetcher=_deny_fetch()).write_pdf()
