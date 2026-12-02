"""API Pydantic schemas for Vulnerability Context endpoints (`08-API-SPEC.md` §9).

Requirements: FR-X-1 to FR-X-7, FR-I-4.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from tmp.vuln.models import (
    VulnAssessmentDTO,
    VulnAssessmentListPageDTO,
    VulnControlEffectivenessDTO,
    VulnControlEffectivenessListDTO,
    VulnDecisionDTO,
    VulnFindingDTO,
    VulnGroupDetailDTO,
    VulnGroupListPageDTO,
    VulnGroupSummaryDTO,
    VulnImportBatchResultDTO,
    VulnImportDTO,
    VulnImportListPageDTO,
    VulnIntelUploadDTO,
    VulnSnapshotDTO,
    VulnSnapshotListPageDTO,
)


class VulnSnapshotCreateRequest(BaseModel):
    """JSON body to freeze a Vulnerability Context snapshot (`08-API-SPEC.md` §9)."""

    source: Literal["platform_model", "otm_import", "none"]
    project_id: uuid.UUID | None = None
    model_version_id: uuid.UUID | None = None
    otm: dict[str, Any] | None = None


class VulnGroupMappingRequest(BaseModel):
    """Manual remap payload pointing a root-cause group to a snapshot node (`08-API-SPEC.md` §9)."""

    node_stable_key: str = Field(min_length=1, max_length=512)
    snapshot_id: uuid.UUID | None = None


class VulnControlEffectivenessUpsertItem(BaseModel):
    """Single control effectiveness record for a snapshot attack class (FR-X-11)."""

    control_key: str = Field(min_length=1, max_length=256)
    attack_class: str = Field(min_length=1, max_length=128)
    effectiveness: Literal["none", "reduces", "blocks"]
    verified: bool
    evidence: dict[str, Any] | list[Any] | None = None


class VulnControlsPutRequest(BaseModel):
    """Control effectiveness batch/single payload (`PUT /vuln/snapshots/{id}/controls`)."""

    controls: list[VulnControlEffectivenessUpsertItem] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _coerce_single_control(cls, data: Any) -> Any:
        if isinstance(data, dict) and "controls" not in data and "control_key" in data:
            return {"controls": [data]}
        return data


class VulnAssessmentRunRequest(BaseModel):
    """Trigger deterministic assessment (+ optional P-VULN-EXPLAIN) for a snapshot."""

    snapshot_id: uuid.UUID
    group_ids: list[uuid.UUID] | None = None
    questionnaire: dict[str, Any] | None = None
    use_llm_explanation: bool = True


class VulnDecisionCreateRequest(BaseModel):
    """Create a confirmation, override, or guarded downgrade proposal (`08-API-SPEC.md` §9)."""

    action: Literal["confirm", "override", "downgrade_proposed"]
    target_tier: Literal["act_now", "fix_soon", "track", "deprioritized"] | None = None
    reason: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    expires_at: dt.date | None = None
    re_review_on_snapshot_change: bool = True


class VulnDecisionSignOffRequest(BaseModel):
    """Security Lead sign-off approving or rejecting a proposed downgrade (`08-API-SPEC.md` §9)."""

    approve: bool
    note: str = ""


class VulnExportRequest(BaseModel):
    """Downloadable export request payload (`POST /api/v1/vuln/exports`, `08-API-SPEC.md` §9)."""

    format: Literal[
        "csv",
        "json",
        "sarif",
        "vex_openvex",
        "vex_cyclonedx",
        "report",
        "feedback",
    ]
    snapshot_id: uuid.UUID | None = None


VulnImportResponse = VulnImportDTO
VulnImportBatchResponse = VulnImportBatchResultDTO
VulnImportListResponse = VulnImportListPageDTO
VulnFindingResponse = VulnFindingDTO
VulnGroupSummaryResponse = VulnGroupSummaryDTO
VulnGroupDetailResponse = VulnGroupDetailDTO
VulnGroupListResponse = VulnGroupListPageDTO
VulnSnapshotResponse = VulnSnapshotDTO
VulnSnapshotListResponse = VulnSnapshotListPageDTO
VulnAssessmentResponse = VulnAssessmentDTO
VulnAssessmentListResponse = VulnAssessmentListPageDTO
VulnDecisionResponse = VulnDecisionDTO
VulnControlEffectivenessResponse = VulnControlEffectivenessDTO
VulnControlEffectivenessListResponse = VulnControlEffectivenessListDTO
VulnIntelUploadResponse = VulnIntelUploadDTO

__all__ = [
    "VulnAssessmentListResponse",
    "VulnAssessmentResponse",
    "VulnAssessmentRunRequest",
    "VulnControlEffectivenessListResponse",
    "VulnControlEffectivenessResponse",
    "VulnControlEffectivenessUpsertItem",
    "VulnControlsPutRequest",
    "VulnDecisionCreateRequest",
    "VulnDecisionResponse",
    "VulnDecisionSignOffRequest",
    "VulnExportRequest",
    "VulnFindingResponse",
    "VulnGroupDetailResponse",
    "VulnGroupListResponse",
    "VulnGroupMappingRequest",
    "VulnGroupSummaryResponse",
    "VulnImportBatchResponse",
    "VulnImportListResponse",
    "VulnImportResponse",
    "VulnIntelUploadResponse",
    "VulnSnapshotCreateRequest",
    "VulnSnapshotListResponse",
    "VulnSnapshotResponse",
]
