"""Phase 5 models: ransomware intelligence, MITRE ATT&CK, cyber news, phishing feed (global, public
data) and per-tenant threat profile, brand monitoring and phishing analyses (RLS)."""
from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import BigInteger, Boolean, Date, DateTime, ForeignKey, Identity, SmallInteger, String, Text, func
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from .core import Base


def _ts() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now())


class AttackTechnique(Base):
    __tablename__ = "attack_techniques"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    tactics: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    url: Mapped[str | None] = mapped_column(String(300))


class AttackGroup(Base):
    __tablename__ = "attack_groups"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    kind: Mapped[str] = mapped_column(String(10))
    name: Mapped[str] = mapped_column(String(200))
    aliases: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    description: Mapped[str | None] = mapped_column(Text)
    techniques: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    url: Mapped[str | None] = mapped_column(String(300))
    modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RwGroup(Base):
    __tablename__ = "rw_groups"
    name: Mapped[str] = mapped_column(String(120), primary_key=True)
    altnames: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    description: Mapped[str | None] = mapped_column(Text)
    first_seen: Mapped[date | None] = mapped_column(Date)
    tools: Mapped[dict | None] = mapped_column(JSONB)
    url: Mapped[str | None] = mapped_column(String(300))
    attack_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    updated_at: Mapped[datetime] = _ts()


class RwVictim(Base):
    __tablename__ = "rw_victims"
    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    key: Mapped[str] = mapped_column(String(64), unique=True)
    group_name: Mapped[str] = mapped_column(String(120))
    victim: Mapped[str] = mapped_column(String(400))
    domain: Mapped[str | None] = mapped_column(String(253))
    country: Mapped[str | None] = mapped_column(String(2))
    sector: Mapped[str | None] = mapped_column(String(80))
    attack_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    discovered: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    description: Mapped[str | None] = mapped_column(Text)
    source_url: Mapped[str | None] = mapped_column(String(400))


class NewsItem(Base):
    __tablename__ = "news_items"
    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    url: Mapped[str] = mapped_column(String(1000), unique=True)
    title_key: Mapped[str] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(60))
    also_reported: Mapped[list] = mapped_column(JSONB, default=list)
    title: Mapped[str] = mapped_column(String(500))
    summary: Mapped[str | None] = mapped_column(Text)
    published: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    categories: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    cve_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    actors: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    technologies: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    severity: Mapped[int] = mapped_column(SmallInteger, default=0)
    fetched_at: Mapped[datetime] = _ts()


class PhishFeed(Base):
    __tablename__ = "phish_feed"
    url_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    url: Mapped[str] = mapped_column(String(2000))
    host: Mapped[str] = mapped_column(String(253))
    source: Mapped[str] = mapped_column(String(32))
    first_seen: Mapped[datetime] = _ts()
    last_seen: Mapped[datetime] = _ts()


class TenantThreatProfile(Base):
    __tablename__ = "tenant_threat_profile"
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True)
    sector: Mapped[str | None] = mapped_column(String(80))
    countries: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    brand_keywords: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    brand_monitoring: Mapped[bool] = mapped_column(Boolean, default=True)
    last_brand_run: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    brand_run_detail: Mapped[str | None] = mapped_column(Text)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class BrandDomain(Base):
    __tablename__ = "brand_domains"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"))
    domain: Mapped[str] = mapped_column(String(253))
    keyword: Mapped[str] = mapped_column(String(120))
    technique: Mapped[str] = mapped_column(String(40))
    sources: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    similarity: Mapped[int] = mapped_column(SmallInteger)
    risk: Mapped[str] = mapped_column(String(8))
    risk_factors: Mapped[list] = mapped_column(JSONB, default=list)
    status: Mapped[str] = mapped_column(String(20), default="new")
    evidence: Mapped[dict] = mapped_column(JSONB, default=dict)
    first_seen: Mapped[datetime] = _ts()
    last_seen: Mapped[datetime] = _ts()
    last_checked: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("findings.id", ondelete="SET NULL"))


class BrandDomainEvent(Base):
    __tablename__ = "brand_domain_events"
    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"))
    brand_domain_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("brand_domains.id", ondelete="CASCADE"))
    at: Mapped[datetime] = _ts()
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    kind: Mapped[str] = mapped_column(String(24))
    from_status: Mapped[str | None] = mapped_column(String(20))
    to_status: Mapped[str | None] = mapped_column(String(20))
    note: Mapped[str | None] = mapped_column(Text)


class PhishAnalysis(Base):
    __tablename__ = "phish_analyses"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    number: Mapped[int] = mapped_column(BigInteger, Identity(always=True), unique=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"))
    input_type: Mapped[str] = mapped_column(String(10))
    subject: Mapped[str] = mapped_column(String(2000))
    verdict: Mapped[str] = mapped_column(String(24))
    confidence: Mapped[str] = mapped_column(String(8))
    score: Mapped[int] = mapped_column(SmallInteger)
    indicators: Mapped[list] = mapped_column(JSONB, default=list)
    evidence: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = _ts()


class NewsBookmark(Base):
    __tablename__ = "news_bookmarks"
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    news_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("news_items.id", ondelete="CASCADE"), primary_key=True)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = _ts()
