"""API Pydantic schemas for Vulnerability Context endpoints (`08-API-SPEC.md` §9).

Requirements: FR-X-1 to FR-X-7, FR-I-4.
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field

from tmp.vuln.models import (
    VulnFindingDTO,
    VulnGroupDetailDTO,
    VulnGroupListPageDTO,
    VulnGroupSummaryDTO,
    VulnImportBatchResultDTO,
    VulnImportDTO,
    VulnImportListPageDTO,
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


VulnImportResponse = VulnImportDTO
VulnImportBatchResponse = VulnImportBatchResultDTO
VulnImportListResponse = VulnImportListPageDTO
VulnFindingResponse = VulnFindingDTO
VulnGroupSummaryResponse = VulnGroupSummaryDTO
VulnGroupDetailResponse = VulnGroupDetailDTO
VulnGroupListResponse = VulnGroupListPageDTO
VulnSnapshotResponse = VulnSnapshotDTO
VulnSnapshotListResponse = VulnSnapshotListPageDTO

__all__ = [
    "VulnFindingResponse",
    "VulnGroupDetailResponse",
    "VulnGroupListResponse",
    "VulnGroupMappingRequest",
    "VulnGroupSummaryResponse",
    "VulnImportBatchResponse",
    "VulnImportListResponse",
    "VulnImportResponse",
    "VulnSnapshotCreateRequest",
    "VulnSnapshotListResponse",
    "VulnSnapshotResponse",
]
