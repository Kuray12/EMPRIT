"""Runtime configuration. Every secret comes from the environment; the process refuses to start
with missing or placeholder secrets so an installation can never run on shared defaults."""
from __future__ import annotations

import base64
import binascii
from functools import lru_cache

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_PLACEHOLDER_MARKERS = ("change-me", "changeme", "replace", "example", "xxxxx")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="EMPRIT_", case_sensitive=False, extra="ignore")

    env: str = "production"
    database_url: str
    migration_database_url: str | None = None
    redis_url: str
    secret_key: str
    data_key: str
    public_url: str = "https://localhost:8443"
    cookie_secure: bool = True
    trusted_proxy_hops: int = 1
    expose_api_docs: bool = False
    # DEVELOPMENT ONLY: allow sign-in without MFA enrolment. Refused unless env == development.
    dev_skip_mfa: bool = False
    # DEVELOPMENT/TEST ONLY: let the scanner reach private addresses (local test targets).
    scan_allow_private: bool = False
    scan_worker_concurrency: int = 1
    # Optional intelligence credentials (core functionality works without them)
    nvd_api_key: str | None = None
    github_token: str | None = None
    # Optional release manifest (JSON) announcing new EMPRIT platform versions to the update manager
    release_manifest_url: str | None = None
    # Requests per minute per API key (integrations)
    api_key_rate_per_minute: int = 600

    session_idle_minutes: int = 30
    session_absolute_hours: int = 12
    mfa_step_minutes: int = 10
    reauth_window_minutes: int = 10
    activation_ttl_hours: int = 72
    password_reset_ttl_minutes: int = 30
    login_max_failures: int = 5
    lockout_minutes: int = 15
    mfa_max_failures: int = 5

    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None
    smtp_starttls: bool = True

    @field_validator("secret_key")
    @classmethod
    def _secret_key_strength(cls, v: str) -> str:
        if len(v) < 32 or any(m in v.lower() for m in _PLACEHOLDER_MARKERS):
            raise ValueError("EMPRIT_SECRET_KEY must be at least 32 random characters (run scripts/generate-env)")
        return v

    @field_validator("data_key")
    @classmethod
    def _data_key_format(cls, v: str) -> str:
        try:
            raw = base64.b64decode(v, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("EMPRIT_DATA_KEY must be base64") from exc
        if len(raw) != 32:
            raise ValueError("EMPRIT_DATA_KEY must decode to exactly 32 bytes (AES-256 key)")
        return v

    @model_validator(mode="after")
    def _dev_flags_only_in_development(self) -> "Settings":
        if self.dev_skip_mfa and self.env != "development":
            raise ValueError("EMPRIT_DEV_SKIP_MFA is only allowed when EMPRIT_ENV=development")
        if self.scan_allow_private and self.env not in ("development", "test"):
            raise ValueError("EMPRIT_SCAN_ALLOW_PRIVATE is only allowed when EMPRIT_ENV is development or test")
        return self

    @property
    def data_key_bytes(self) -> bytes:
        return base64.b64decode(self.data_key)

    @property
    def smtp_configured(self) -> bool:
        return bool(self.smtp_host and self.smtp_from)

    @property
    def session_cookie_name(self) -> str:
        return "__Host-emprit_session" if self.cookie_secure else "emprit_session"

    @property
    def csrf_cookie_name(self) -> str:
        return "__Host-emprit_csrf" if self.cookie_secure else "emprit_csrf"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
