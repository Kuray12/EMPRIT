"""White-label branding (MSSP): Superadmin-only management, public read, safe sinks."""
import io

import pytest
from sqlalchemy import text

from conftest import audit_rows, login, make_user, new_client, owner_engine


def _png(w=64, h=64, color=(200, 30, 30, 255)) -> bytes:
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGBA", (w, h), color).save(buf, "PNG")
    return buf.getvalue()


@pytest.fixture(autouse=True)
def _reset_branding():
    from app import branding

    def clean():
        with owner_engine.connect() as c:
            c.execute(text("DELETE FROM platform_settings WHERE key = 'branding'"))
            c.execute(text("DELETE FROM platform_assets"))
        branding.invalidate()

    clean()
    yield
    clean()


def test_default_branding_is_public():
    r = new_client().get("/api/v1/branding")
    assert r.status_code == 200
    assert r.json() == {"product_name": "EMPRIT", "tagline": "Cybersecurity Intelligence Platform", "custom": False, "logo_url": None}
    assert new_client().get("/api/v1/branding/logo").status_code == 404


def test_only_superadmin_manages_branding(tenant_a):
    for role in ("company_admin", "security_analyst"):
        c = login(make_user(tenant_a, role))
        assert c.get("/api/v1/platform/branding").status_code == 403
        assert c.put("/api/v1/platform/branding", json={"product_name": "Evil"}).status_code == 403
        assert c.post("/api/v1/platform/branding/logo", files={"file": ("l.png", _png(), "image/png")}).status_code == 403
        assert c.delete("/api/v1/platform/branding/logo").status_code == 403
    anon = new_client()
    assert anon.put("/api/v1/platform/branding", json={"product_name": "Evil"}).status_code in (401, 403)
    assert new_client().get("/api/v1/branding").json()["product_name"] == "EMPRIT"


def test_superadmin_rebrands_name_and_logo(tenant_a):
    sa_user = make_user(None, "superadmin")
    sa = login(sa_user)
    r = sa.put("/api/v1/platform/branding", json={"product_name": "Acme SOC", "tagline": "Managed Security by Acme"})
    assert r.status_code == 200, r.text
    assert r.json()["product_name"] == "Acme SOC" and r.json()["custom"] is True

    up = sa.post("/api/v1/platform/branding/logo", files={"file": ("l.png", _png(1024, 300), "image/png")})
    assert up.status_code == 200, up.text
    logo_url = up.json()["logo_url"]
    assert logo_url.startswith("/api/v1/branding/logo?v=")

    pub = new_client()
    b = pub.get("/api/v1/branding").json()
    assert b == {"product_name": "Acme SOC", "tagline": "Managed Security by Acme", "custom": True, "logo_url": logo_url}
    img = pub.get(logo_url)
    assert img.status_code == 200 and img.headers["content-type"] == "image/png"
    from PIL import Image

    im = Image.open(io.BytesIO(img.content))
    assert im.format == "PNG" and max(im.size) <= 512

    # brand reaches the authenticator label of newly enrolled users
    from app.security import totp

    assert "issuer=Acme%20SOC" in totp.provisioning_uri(totp.new_secret(), "a@example.test")

    actions = [a for a in audit_rows() if a["action"].startswith("platform.branding")]
    assert {"platform.branding_updated", "platform.branding_logo_updated"} <= {a["action"] for a in actions}

    assert sa.delete("/api/v1/platform/branding/logo").json()["logo_url"] is None
    assert sa.put("/api/v1/platform/branding", json={"product_name": None, "tagline": "Cybersecurity Intelligence Platform"}).status_code == 200
    assert new_client().get("/api/v1/branding").json()["custom"] is False


@pytest.mark.parametrize("name", ['Acme"; } body{display:none', "Acme\nSOC", "Acme\\SOC", "<b>Acme</b>", "", "x" * 41, "_Acme", "Acme@SOC"])
def test_invalid_names_rejected(name):
    sa = login(make_user(None, "superadmin"))
    r = sa.put("/api/v1/platform/branding", json={"product_name": name or "   "})
    if name == "":
        assert r.status_code == 200 and r.json()["product_name"] == "EMPRIT"  # empty = default
    else:
        assert r.status_code == 422, (name, r.text)


def test_logo_validation():
    sa = login(make_user(None, "superadmin"))
    assert sa.post("/api/v1/platform/branding/logo", files={"file": ("x.svg", b"<svg xmlns='http://www.w3.org/2000/svg'/>", "image/svg+xml")}).status_code == 422
    assert sa.post("/api/v1/platform/branding/logo", files={"file": ("x.gif", b"GIF89a" + b"\0" * 20, "image/gif")}).status_code == 422
    big = sa.post("/api/v1/platform/branding/logo", files={"file": ("x.png", b"\x89PNG" + b"\0" * (600 * 1024), "image/png")})
    assert big.status_code == 413
    # decompression bomb: tiny file, huge declared canvas
    from PIL import Image

    buf = io.BytesIO()
    Image.new("1", (6000, 6000)).save(buf, "PNG")
    assert len(buf.getvalue()) < 512 * 1024
    assert sa.post("/api/v1/platform/branding/logo", files={"file": ("bomb.png", buf.getvalue(), "image/png")}).status_code == 422


def test_branded_name_is_css_escaped_in_pdf_margins():
    from app.reports.render import css_string

    assert str(css_string('A"\n}x{')) == "A\\22 \\a \\7d x\\7b "
    assert str(css_string("Acme SOC · Report (1)")) == "Acme SOC · Report (1)"
