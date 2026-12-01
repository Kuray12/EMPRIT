"""Test harness. Runs against a real PostgreSQL (database ``emprit_test``) and Redis, inside the
shipped backend image:  docker compose --profile test run --rm api-test

The schema is rebuilt from migrations at session start, so RLS policies, grants and audit
triggers under test are exactly the ones deployed."""
from __future__ import annotations

import os
import time
import uuid
from dataclasses import dataclass

import pyotp
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text

OWNER_URL = os.environ["EMPRIT_MIGRATION_DATABASE_URL"]
if not OWNER_URL.rsplit("/", 1)[-1].startswith("emprit_test"):
    raise RuntimeError("Refusing to run tests against a non-test database")

from app.security.passwords import hash_password  # noqa: E402
from app.security.tokens import encrypt_secret  # noqa: E402

PASSWORD = "Granite-Lantern-Orbit-47"
owner_engine = create_engine(OWNER_URL, isolation_level="AUTOCOMMIT")


@pytest.fixture(scope="session", autouse=True)
def fresh_schema():
    with owner_engine.connect() as c:
        c.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        c.execute(text("CREATE SCHEMA public"))
        c.execute(text("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
    cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(os.path.dirname(__file__), "..", "alembic"))
    command.upgrade(cfg, "head")
    yield


@pytest.fixture(autouse=True)
def clean_redis():
    from app import ratelimit

    ratelimit.client().flushdb()
    yield


def make_tenant(name: str | None = None) -> uuid.UUID:
    tid = uuid.uuid4()
    slug = f"t-{tid.hex[:12]}"
    with owner_engine.connect() as c:
        c.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, :n, :s)"),
                  {"id": tid, "n": name or slug, "s": slug})
    return tid


@dataclass
class TestUser:
    id: uuid.UUID
    email: str
    role: str
    tenant_id: uuid.UUID | None
    totp_secret: str
    password: str = PASSWORD


def make_user(tenant_id: uuid.UUID | None, role: str, *, status: str = "active", mfa: bool = True) -> TestUser:
    uid = uuid.uuid4()
    email = f"{role}.{uid.hex[:10]}@example.test"
    secret = pyotp.random_base32(32)
    with owner_engine.connect() as c:
        c.execute(text(
            "INSERT INTO users (id, tenant_id, email, full_name, role, status, password_hash, mfa_enrolled) "
            "VALUES (:id, :t, :e, :n, :r, :s, :p, :m)"),
            {"id": uid, "t": tenant_id, "e": email, "n": "Test Person", "r": role, "s": status,
             "p": hash_password(PASSWORD), "m": mfa})
        if mfa:
            c.execute(text("INSERT INTO mfa_totp (user_id, secret_enc, confirmed_at) VALUES (:u, :s, now())"),
                      {"u": uid, "s": encrypt_secret(secret, bound_to=uid)})
    return TestUser(uid, email, role, tenant_id, secret)


def fresh_totp(user: TestUser) -> str:
    """Clear replay state so a test can log the same user in more than once per 30s window."""
    with owner_engine.connect() as c:
        c.execute(text("UPDATE mfa_totp SET last_used_step = 0 WHERE user_id = :u"), {"u": user.id})
    return pyotp.TOTP(user.totp_secret).now()


def new_client():
    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app, base_url="https://testserver")
    token = client.get("/api/v1/auth/csrf").json()["csrf_token"]
    client.headers["X-CSRF-Token"] = token
    return client


def login(user: TestUser):
    client = new_client()
    r = client.post("/api/v1/auth/login", json={"email": user.email, "password": user.password})
    assert r.status_code == 200, r.text
    assert r.json()["next"] == "mfa"
    r = client.post("/api/v1/auth/mfa/verify", json={"code": fresh_totp(user)})
    assert r.status_code == 200, r.text
    return client


def reauth(client, user: TestUser) -> None:
    r = client.post("/api/v1/auth/reauth", json={"password": user.password, "code": fresh_totp(user)})
    assert r.status_code == 200, r.text


def audit_rows(where: str = "TRUE", **params) -> list[dict]:
    with owner_engine.connect() as c:
        return [dict(r._mapping) for r in c.execute(text(f"SELECT * FROM audit_events WHERE {where} ORDER BY id"), params)]


@pytest.fixture
def tenant_a():
    return make_tenant("Alpha Bank")


@pytest.fixture
def tenant_b():
    return make_tenant("Bravo Ministry")


@pytest.fixture
def superadmin():
    return make_user(None, "superadmin")


def wait_next_totp_window() -> None:
    time.sleep(30 - (time.time() % 30) + 0.5)


def acting_superadmin(tenant_id):
    """User, organization and integration administration is Superadmin-only: tests act through a
    superadmin inside the organization (X-Emprit-Tenant), returning (client, user)."""
    sa = make_user(None, "superadmin")
    c = login(sa)
    c.headers["X-Emprit-Tenant"] = str(tenant_id)
    return c, sa
