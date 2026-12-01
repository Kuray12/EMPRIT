import pyotp
from sqlalchemy import text

from conftest import acting_superadmin, audit_rows, login, make_user, new_client, owner_engine


def _token_from(url: str) -> str:
    assert "#token=" in url  # token travels in the URL fragment, never the query string
    return url.split("#token=", 1)[1]


def test_invitation_activation_and_mfa_enrolment(tenant_a):
    c, _ = acting_superadmin(tenant_a)
    r = c.post("/api/v1/users", json={"email": "New.Analyst@Example.test", "full_name": "Nadia Analyst", "role": "security_analyst"})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["user"]["status"] == "pending_activation"
    assert body["user"]["email"] == "new.analyst@example.test"
    assert body["activation"]["delivery"] == "manual"  # no SMTP in tests
    token = _token_from(body["activation"]["url"])

    # the raw token is never stored
    with owner_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM user_tokens WHERE token_hash = :t"), {"t": token}).scalar() == 0

    u = new_client()
    info = u.post("/api/v1/auth/activation/inspect", json={"token": token}).json()
    assert info["email"] == "new.analyst@example.test"

    weak = u.post("/api/v1/auth/activation/complete", json={"token": token, "password": "short"})
    assert weak.status_code == 422

    r = u.post("/api/v1/auth/activation/complete", json={"token": token, "password": "Copper-Meadow-Signal-82"})
    assert r.status_code == 200 and r.json()["next"] == "mfa_enroll"
    assert u.get("/api/v1/me").json()["detail"]["code"] == "mfa_enrollment_required"

    start = u.post("/api/v1/auth/mfa/enroll/start").json()
    assert start["otpauth_uri"].startswith("otpauth://totp/")
    assert start["qr_svg_data_uri"].startswith("data:image/svg+xml")
    assert u.post("/api/v1/auth/mfa/enroll/confirm", json={"code": "123456"}).status_code == 400
    done = u.post("/api/v1/auth/mfa/enroll/confirm", json={"code": pyotp.TOTP(start["secret"]).now()})
    assert done.status_code == 200, done.text
    assert len(done.json()["recovery_codes"]) == 10

    me = u.get("/api/v1/me").json()
    assert me["user"]["email"] == "new.analyst@example.test"
    assert audit_rows("action = 'user.activated' AND actor_email = :e", e="new.analyst@example.test")

    # activation token is single use
    again = new_client().post("/api/v1/auth/activation/complete", json={"token": token, "password": "Copper-Meadow-Signal-82"})
    assert again.status_code == 404


def test_expired_activation_token_rejected(tenant_a):
    c, _ = acting_superadmin(tenant_a)
    body = c.post("/api/v1/users", json={"email": "late@example.test", "full_name": "Late User", "role": "security_analyst"}).json()
    token = _token_from(body["activation"]["url"])
    with owner_engine.connect() as conn:
        conn.execute(text("UPDATE user_tokens SET expires_at = now() - interval '1 minute'"))
    assert new_client().post("/api/v1/auth/activation/inspect", json={"token": token}).status_code == 404


def test_resend_invalidates_previous_link(tenant_a):
    c, _ = acting_superadmin(tenant_a)
    body = c.post("/api/v1/users", json={"email": "resend@example.test", "full_name": "Re Send", "role": "security_analyst"}).json()
    first = _token_from(body["activation"]["url"])
    second = _token_from(c.post(f"/api/v1/users/{body['user']['id']}/resend-invitation").json()["activation"]["url"])
    assert first != second
    assert new_client().post("/api/v1/auth/activation/inspect", json={"token": first}).status_code == 404
    assert new_client().post("/api/v1/auth/activation/inspect", json={"token": second}).status_code == 200


def test_pending_user_cannot_sign_in(tenant_a):
    c, _ = acting_superadmin(tenant_a)
    c.post("/api/v1/users", json={"email": "pending@example.test", "full_name": "Pending", "role": "security_analyst"})
    r = new_client().post("/api/v1/auth/login", json={"email": "pending@example.test", "password": "anything-at-all-1"})
    assert r.status_code == 401
