"""Typed DTOs and domain structures for the isolated Vulnerability Context module.

Requirements: FR-X-1, FR-X-2, FR-X-3, FR-I-4.
"""

from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, Field

from tmp.core.model.enums import Severity


@dataclass(slots=True)
class NormalizedFinding:
    """Normalized finding record produced before persistence (FR-X-2)."""

    tool: str
    source_format: str
    rule_id: str
    cwe: list[str]
    title: str
    description: str
    severity: Severity
    location: dict[str, Any]
    evidence: dict[str, Any]
    raw: dict[str, Any] = field(default_factory=dict)
    cve_ids: list[str] = field(default_factory=list)
    fingerprint: str = ""
    root_cause_key: str = ""


@dataclass(frozen=True, slots=True)
class ParsedFindingsFile:
    """Validated parse result for a single uploaded scanner or SBOM artifact."""

    format: str
    tool: str
    sha256: str
    findings: list[NormalizedFinding]


class VulnImportDTO(BaseModel):
    """Persisted import batch metadata with finding/group counts (08-API-SPEC §9)."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    snapshot_id: uuid.UUID | None = None
    filename: str
    tool: str
    format: str
    sha256: str
    storage_uri: str | None = None
    counts: dict[str, Any] = Field(default_factory=dict)
    imported_by: uuid.UUID | None = None
    imported_at: dt.datetime


class VulnImportBatchResultDTO(BaseModel):
    """HTTP 202 response envelope for single or multi-file import uploads."""

    import_id: uuid.UUID
    status: str = "completed"
    status_url: str
    snapshot_id: uuid.UUID | None = None
    total_findings: int
    total_groups: int
    deduplicated_count: int
    imports: list[VulnImportDTO] = Field(default_factory=list)


class VulnImportListPageDTO(BaseModel):
    """Paginated list of vulnerability imports."""

    items: list[VulnImportDTO] = Field(default_factory=list)
    next_cursor: str | None = None
    total: int


class VulnFindingDTO(BaseModel):
    """Normalized finding read DTO exposed in group detail views (FR-X-2)."""

    id: uuid.UUID
    import_id: uuid.UUID
    group_id: uuid.UUID | None = None
    tool: str
    rule_id: str
    cwe: list[str] = Field(default_factory=list)
    title: str
    description: str = ""
    severity: Severity
    location: dict[str, Any] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)
    fingerprint: str


class VulnDecisionDTO(BaseModel):
    """Decision / sign-off record on a contextualized vulnerability assessment (FR-X-9)."""

    id: uuid.UUID
    assessment_id: uuid.UUID
    action: Literal[
        "confirm",
        "override",
        "downgrade_proposed",
        "downgrade_approved",
        "downgrade_rejected",
    ]
    target_tier: str | None = None
    reason: str | None = None
    evidence_ids: list[str] = Field(default_factory=list)
    signed_off_by: uuid.UUID | None = None
    expires_at: dt.date | None = None
    re_review_on_snapshot_change: bool = True
    created_at: dt.datetime


class VulnAssessmentDTO(BaseModel):
    """Contextualized prioritization assessment output (`08-API-SPEC.md` §9, FR-X-8..10)."""

    id: uuid.UUID
    group_id: uuid.UUID
    snapshot_id: uuid.UUID
    tier: Literal["act_now", "fix_soon", "track", "deprioritized"]
    original_severity: Severity
    factors: dict[str, Any] = Field(default_factory=dict)
    linked_threat_key: str | None = None
    confidence: float | None = None
    explanation: str | None = None
    review_again_if: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    re_review_required: bool = False
    architectural_context: bool = True
    decisions: list[VulnDecisionDTO] = Field(default_factory=list)
    created_at: dt.datetime


class VulnAssessmentListPageDTO(BaseModel):
    """Paginated list of vulnerability assessments."""

    items: list[VulnAssessmentDTO] = Field(default_factory=list)
    next_cursor: str | None = None
    total: int


class VulnControlEffectivenessDTO(BaseModel):
    """Per-attack-class control effectiveness record (FR-X-11)."""

    snapshot_id: uuid.UUID
    control_key: str
    attack_class: str
    effectiveness: Literal["none", "reduces", "blocks"]
    verified: bool
    evidence: dict[str, Any] = Field(default_factory=dict)


class VulnControlEffectivenessListDTO(BaseModel):
    """List envelope for snapshot control effectiveness records."""

    snapshot_id: uuid.UUID
    items: list[VulnControlEffectivenessDTO] = Field(default_factory=list)
    total: int


class VulnIntelUploadDTO(BaseModel):
    """Summary response for EPSS / KEV file uploads (FR-X-5)."""

    kind: Literal["epss", "kev"]
    records_processed: int
    inserted: int
    updated: int
    source_date: dt.date


class VulnExportFileDTO(BaseModel):
    """Downloadable Vulnerability Context export envelope stored and served by API (FR-X-12/13)."""

    format: str
    snapshot_id: uuid.UUID
    filename: str
    media_type: str
    sha256: str
    storage_uri: str
    content: bytes


class VulnGroupSummaryDTO(BaseModel):
    """Root-cause group summary returned in `GET /api/v1/vuln/findings` (FR-X-3, S13b)."""

    id: uuid.UUID
    snapshot_id: uuid.UUID | None = None
    root_cause_key: str
    title: str
    severity: Severity
    tier: str | None = None
    mapped_node_id: uuid.UUID | None = None
    mapped_node_key: str | None = None
    mapped_node_name: str | None = None
    mapping_confidence: float | None = None
    mapping_status: str = "unmapped"
    raw_count: int
    tools: list[str] = Field(default_factory=list)
    cwes: list[str] = Field(default_factory=list)
    sample_locations: list[dict[str, Any]] = Field(default_factory=list)
    re_review_required: bool = False
    architectural_context: bool = True


class VulnGroupDetailDTO(BaseModel):
    """Full root-cause group detail including member findings and evidence (S13c)."""

    id: uuid.UUID
    snapshot_id: uuid.UUID | None = None
    root_cause_key: str
    title: str
    severity: Severity
    tier: str | None = None
    mapped_node_id: uuid.UUID | None = None
    mapped_node_key: str | None = None
    mapped_node_name: str | None = None
    mapping_confidence: float | None = None
    mapping_status: str = "unmapped"
    raw_count: int
    tools: list[str] = Field(default_factory=list)
    cwes: list[str] = Field(default_factory=list)
    findings: list[VulnFindingDTO] = Field(default_factory=list)
    assessment_id: uuid.UUID | None = None
    linked_threat_key: str | None = None
    factors: dict[str, Any] = Field(default_factory=dict)
    explanation: str | None = None
    review_again_if: list[str] = Field(default_factory=list)
    decisions: list[VulnDecisionDTO] = Field(default_factory=list)
    re_review_required: bool = False
    architectural_context: bool = True


class VulnGroupListPageDTO(BaseModel):
    """Paginated root-cause group list with raw finding total count."""

    items: list[VulnGroupSummaryDTO] = Field(default_factory=list)
    next_cursor: str | None = None
    total: int
    raw_findings_total: int


class VulnSnapshotDTO(BaseModel):
    """Immutable frozen snapshot metadata (`08-API-SPEC.md` §9, FR-X-4)."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    project_id: uuid.UUID | None = None
    source: Literal["platform_model", "otm_import", "none"]
    model_version_id: uuid.UUID | None = None
    content_hash: str
    frozen_at: dt.datetime
    node_count: int = 0
    threat_count: int = 0
    banner: str | None = None


class VulnSnapshotListPageDTO(BaseModel):
    """Paginated list of frozen snapshots."""

    items: list[VulnSnapshotDTO] = Field(default_factory=list)
    next_cursor: str | None = None
    total: int
