"""Phase 6 models: rating configuration, rating snapshots and improvement-plan items."""
from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal

from sqlalchemy import BigInteger, DateTime, ForeignKey, Identity, Numeric, SmallInteger, String, Text, func
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from .core import Base


class RatingConfig(Base):
    __tablename__ = "rating_config"
    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, default=1)
    weights: Mapped[dict] = mapped_column(JSONB)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class RatingSnapshot(Base):
    __tablename__ = "rating_snapshots"
    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"))
    calculated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    trigger: Mapped[str] = mapped_column(String(40))
    score: Mapped[int | None] = mapped_column(SmallInteger)
    grade: Mapped[str | None] = mapped_column(String(1))
    raw_score: Mapped[Decimal | None] = mapped_column(Numeric(5, 2))
    cap: Mapped[int | None] = mapped_column(SmallInteger)
    coverage_pct: Mapped[int] = mapped_column(SmallInteger)
    confidence: Mapped[str] = mapped_column(String(8))
    modules: Mapped[dict] = mapped_column(JSONB)
    contributions: Mapped[list] = mapped_column(JSONB)
    reasons: Mapped[list] = mapped_column(JSONB, default=list)
    breakdown: Mapped[dict] = mapped_column(JSONB, default=dict)
    weights: Mapped[dict] = mapped_column(JSONB)


class ImprovementItem(Base):
    __tablename__ = "improvement_items"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    number: Mapped[int] = mapped_column(BigInteger, Identity(always=True), unique=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"))
    key: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(10))
    module: Mapped[str] = mapped_column(String(40))
    title: Mapped[str] = mapped_column(String(300))
    issue: Mapped[str] = mapped_column(Text)
    horizon: Mapped[str] = mapped_column(String(8))
    priority: Mapped[int] = mapped_column(SmallInteger)
    status: Mapped[str] = mapped_column(String(12), default="open")
    finding_ids: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(UUID(as_uuid=True)), default=list)
    details: Mapped[dict] = mapped_column(JSONB, default=dict)
    owner_team: Mapped[str | None] = mapped_column(String(120))
    est_impact: Mapped[Decimal | None] = mapped_column(Numeric(5, 2))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
