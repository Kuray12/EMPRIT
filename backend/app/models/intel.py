"""ORM mappings for Phase 3 (schema: 0004_vuln_api_intel).

Global intelligence tables (cves, cve_products, kev, epss, ghsa, intel_feeds) hold public data and
carry no tenant_id. Tenant data (software, api_endpoints) is RLS-protected like every other tenant table."""
from __future__ import annotations

import uuid
from datetime import date, datetime
from decimal import Decimal

from sqlalchemy import BigInteger, Boolean, Date, DateTime, ForeignKey, Identity, Integer, Numeric, SmallInteger, String, Text, func
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from .core import Base


class IntelFeed(Base):
    __tablename__ = "intel_feeds"
    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    last_success: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_attempt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(16), default="never")
    detail: Mapped[str | None] = mapped_column(Text)
    records: Mapped[int] = mapped_column(Integer, default=0)
    cursor: Mapped[dict] = mapped_column(JSONB, default=dict)


class Cve(Base):
    __tablename__ = "cves"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    description: Mapped[str | None] = mapped_column(Text)
    cvss_version: Mapped[str | None] = mapped_column(String(8))
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    cvss_severity: Mapped[str | None] = mapped_column(String(10))
    cvss_vector: Mapped[str | None] = mapped_column(String(200))
    cwe: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)
    references: Mapped[list] = mapped_column("references_", JSONB, default=list)
    vuln_status: Mapped[str | None] = mapped_column(String(32))
    source: Mapped[str] = mapped_column(String(16), default="nvd")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class CveProduct(Base):
    __tablename__ = "cve_products"
    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), ForeignKey("cves.id", ondelete="CASCADE"))
    part: Mapped[str] = mapped_column(String(1))
    vendor: Mapped[str] = mapped_column(String(120))
    product: Mapped[str] = mapped_column(String(160))
    version: Mapped[str | None] = mapped_column(String(80))
    version_start_including: Mapped[str | None] = mapped_column(String(80))
    version_start_excluding: Mapped[str | None] = mapped_column(String(80))
    version_end_including: Mapped[str | None] = mapped_column(String(80))
    version_end_excluding: Mapped[str | None] = mapped_column(String(80))
    criteria: Mapped[str] = mapped_column(String(400))


class Kev(Base):
    __tablename__ = "kev"
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor_project: Mapped[str | None] = mapped_column(String(200))
    product: Mapped[str | None] = mapped_column(String(200))
    name: Mapped[str | None] = mapped_column(String(400))
    date_added: Mapped[date | None] = mapped_column(Date)
    due_date: Mapped[date | None] = mapped_column(Date)
    required_action: Mapped[str | None] = mapped_column(Text)
    ransomware_use: Mapped[str | None] = mapped_column(String(16))
    notes: Mapped[str | None] = mapped_column(Text)


class Epss(Base):
    __tablename__ = "epss"
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    score: Mapped[Decimal] = mapped_column(Numeric(6, 5))
    percentile: Mapped[Decimal] = mapped_column(Numeric(6, 5))
    as_of: Mapped[date] = mapped_column(Date)


class Ghsa(Base):
    __tablename__ = "ghsa"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    cve_id: Mapped[str | None] = mapped_column(String(32))
    summary: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str | None] = mapped_column(String(16))
    ecosystem: Mapped[str | None] = mapped_column(String(40))
    package: Mapped[str | None] = mapped_column(String(200))
    vulnerable_range: Mapped[str | None] = mapped_column(String(200))
    patched: Mapped[str | None] = mapped_column(String(120))
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    url: Mapped[str | None] = mapped_column(String(300))


class IntelProductSync(Base):
    __tablename__ = "intel_product_sync"
    vendor: Mapped[str] = mapped_column(String(120), primary_key=True)
    product: Mapped[str] = mapped_column(String(160), primary_key=True)
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    cve_count: Mapped[int] = mapped_column(Integer, default=0)


class Software(Base):
    __tablename__ = "software"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"))
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"))
    vendor: Mapped[str] = mapped_column(String(120))
    product: Mapped[str] = mapped_column(String(160))
    display_name: Mapped[str] = mapped_column(String(160))
    version: Mapped[str | None] = mapped_column(String(80))
    source: Mapped[str] = mapped_column(String(32))
    raw: Mapped[str | None] = mapped_column(String(400))
    backport_hint: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(10), default="active")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_scan_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))


class ApiEndpoint(Base):
    __tablename__ = "api_endpoints"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"))
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"))
    method: Mapped[str] = mapped_column(String(10))
    path: Mapped[str] = mapped_column(String(600))
    source: Mapped[str] = mapped_column(String(16))
    documented: Mapped[bool] = mapped_column(Boolean, default=False)
    auth_required: Mapped[bool | None] = mapped_column(Boolean)
    spec_requires_auth: Mapped[bool | None] = mapped_column(Boolean)
    last_status: Mapped[int | None] = mapped_column(SmallInteger)
    version: Mapped[str | None] = mapped_column(String(20))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
