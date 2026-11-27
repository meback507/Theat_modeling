"""SQLAlchemy ORM models for the isolated Vulnerability Context module (`vuln_*`).

Mirrors docs/spec/03-DATA-MODEL.md section 3.
Requirements: FR-X-1 to FR-X-14, FR-A-6.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import Boolean, CheckConstraint, Date, DateTime, Numeric, Text, func
from sqlalchemy.dialects.postgresql import ARRAY, ENUM, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from tmp.core.common.ids import uuid7
from tmp.core.model.enums import Severity


class VulnBase(DeclarativeBase):
    """Separate declarative base so core metadata stays free of vuln_* tables."""


def _severity_enum() -> ENUM:
    return ENUM(
        Severity,
        name="severity",
        create_type=False,
        values_callable=lambda cls: [item.value for item in cls],
    )


class VulnSnapshotORM(VulnBase):
    __tablename__ = "vuln_snapshots"
    __table_args__ = (
        CheckConstraint(
            "source in ('platform_model','otm_import','none')",
            name="ck_vuln_snapshots_source",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    project_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    source: Mapped[str] = mapped_column(Text, nullable=False)
    model_version_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    otm: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    frozen_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    content_hash: Mapped[str] = mapped_column(Text, nullable=False)


class VulnImportORM(VulnBase):
    __tablename__ = "vuln_imports"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    snapshot_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    tool: Mapped[str | None] = mapped_column(Text)
    format: Mapped[str | None] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(Text, nullable=False)
    storage_uri: Mapped[str | None] = mapped_column(Text)
    counts: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    imported_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    imported_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class VulnFindingORM(VulnBase):
    __tablename__ = "vuln_findings"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    import_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    group_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    tool: Mapped[str | None] = mapped_column(Text)
    rule_id: Mapped[str | None] = mapped_column(Text)
    cwe: Mapped[list[str] | None] = mapped_column(ARRAY(Text))
    title: Mapped[str | None] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[Severity | None] = mapped_column(_severity_enum())
    location: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    raw: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    fingerprint: Mapped[str] = mapped_column(Text, nullable=False)


class VulnGroupORM(VulnBase):
    __tablename__ = "vuln_groups"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    root_cause_key: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str | None] = mapped_column(Text)
    mapped_node_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    mapping_confidence: Mapped[float | None] = mapped_column(Numeric(3, 2, asdecimal=False))
    mapping_status: Mapped[str] = mapped_column(Text, nullable=False, default="unmapped")


class VulnAssessmentORM(VulnBase):
    __tablename__ = "vuln_assessments"
    __table_args__ = (
        CheckConstraint(
            "tier in ('act_now','fix_soon','track','deprioritized')",
            name="ck_vuln_assessments_tier",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    group_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    snapshot_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    tier: Mapped[str] = mapped_column(Text, nullable=False)
    original_severity: Mapped[Severity | None] = mapped_column(_severity_enum())
    factors: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    linked_threat_key: Mapped[str | None] = mapped_column(Text)
    confidence: Mapped[float | None] = mapped_column(Numeric(3, 2, asdecimal=False))
    explanation: Mapped[str | None] = mapped_column(Text)
    evidence: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class VulnDecisionORM(VulnBase):
    __tablename__ = "vuln_decisions"
    __table_args__ = (
        CheckConstraint(
            "action in ('confirm','override','downgrade_proposed',"
            "'downgrade_approved','downgrade_rejected')",
            name="ck_vuln_decisions_action",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    assessment_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str | None] = mapped_column(Text)
    signed_off_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    expires_at: Mapped[dt.date | None] = mapped_column(Date)
    re_review_on_snapshot_change: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class VulnControlEffectivenessORM(VulnBase):
    __tablename__ = "vuln_control_effectiveness"
    __table_args__ = (
        CheckConstraint(
            "effectiveness in ('none','reduces','blocks')",
            name="ck_vuln_control_eff",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    snapshot_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    control_key: Mapped[str] = mapped_column(Text, primary_key=True)
    attack_class: Mapped[str] = mapped_column(Text, primary_key=True)
    effectiveness: Mapped[str | None] = mapped_column(Text)
    verified: Mapped[bool] = mapped_column(Boolean, nullable=False)
    evidence: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class VulnExploitIntelORM(VulnBase):
    __tablename__ = "vuln_exploit_intel"

    cve: Mapped[str] = mapped_column(Text, primary_key=True)
    epss: Mapped[float | None] = mapped_column(Numeric(6, 5, asdecimal=False))
    kev: Mapped[bool | None] = mapped_column(Boolean)
    source_date: Mapped[dt.date | None] = mapped_column(Date)
