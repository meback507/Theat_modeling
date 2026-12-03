"""SQLAlchemy ORM models for Knowledge Base and Rule Packs.

Mirrors docs/spec/03-DATA-MODEL.md section 2.
Requirements: FR-K-1, FR-K-2.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import Boolean, CheckConstraint, DateTime, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from tmp.core.common.db import Base
from tmp.core.common.ids import uuid7


class KBSourceORM(Base):
    __tablename__ = "kb_sources"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[str | None] = mapped_column(Text)
    version: Mapped[str | None] = mapped_column(Text)
    license: Mapped[str | None] = mapped_column(Text)
    imported_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class KBItemORM(Base):
    __tablename__ = "kb_items"

    source_id: Mapped[str] = mapped_column(Text, primary_key=True)
    code: Mapped[str] = mapped_column(Text, primary_key=True)
    title: Mapped[str | None] = mapped_column(Text)
    body: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class KBMappingORM(Base):
    __tablename__ = "kb_mappings"

    from_source: Mapped[str] = mapped_column(Text, primary_key=True)
    from_code: Mapped[str] = mapped_column(Text, primary_key=True)
    to_source: Mapped[str] = mapped_column(Text, primary_key=True)
    to_code: Mapped[str] = mapped_column(Text, primary_key=True)
    kind: Mapped[str] = mapped_column(Text, primary_key=True)


class RulePackORM(Base):
    __tablename__ = "rule_packs"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    version: Mapped[str] = mapped_column(Text, primary_key=True)
    manifest_hash: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool | None] = mapped_column(Boolean)


class KBImportRevisionORM(Base):
    __tablename__ = "kb_import_revisions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    sources_summary: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    diff_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    previous_bundles: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    rolled_back_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DraftRuleORM(Base):
    __tablename__ = "draft_rules"
    __table_args__ = (
        CheckConstraint(
            "status in ('draft','tested','approved','rejected')",
            name="ck_draft_rules_status",
        ),
        CheckConstraint(
            "status <> 'approved' OR (tests_passed = true AND approved_by IS NOT NULL)",
            name="ck_draft_rules_approval_invariant",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    project_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    rule_id: Mapped[str] = mapped_column(Text, nullable=False)
    pack: Mapped[str] = mapped_column(Text, nullable=False, default="learned")
    title: Mapped[str] = mapped_column(Text, nullable=False)
    rule_yaml: Mapped[str] = mapped_column(Text, nullable=False)
    positive_cases: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    negative_cases: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source_fact_key: Mapped[str | None] = mapped_column(Text)
    evidence_refs: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="draft")
    tests_passed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    test_results: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    proposed_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    approved_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    approved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    rejected_reason: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
