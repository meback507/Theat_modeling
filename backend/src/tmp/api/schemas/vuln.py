"""API Pydantic schemas for Vulnerability Context endpoints (`08-API-SPEC.md` §9).

Requirements: FR-X-1, FR-X-2, FR-X-3, FR-I-4.
"""

from __future__ import annotations

from tmp.vuln.models import (
    VulnFindingDTO,
    VulnGroupDetailDTO,
    VulnGroupListPageDTO,
    VulnGroupSummaryDTO,
    VulnImportBatchResultDTO,
    VulnImportDTO,
    VulnImportListPageDTO,
)

VulnImportResponse = VulnImportDTO
VulnImportBatchResponse = VulnImportBatchResultDTO
VulnImportListResponse = VulnImportListPageDTO
VulnFindingResponse = VulnFindingDTO
VulnGroupSummaryResponse = VulnGroupSummaryDTO
VulnGroupDetailResponse = VulnGroupDetailDTO
VulnGroupListResponse = VulnGroupListPageDTO

__all__ = [
    "VulnFindingResponse",
    "VulnGroupDetailResponse",
    "VulnGroupListResponse",
    "VulnGroupSummaryResponse",
    "VulnImportBatchResponse",
    "VulnImportListResponse",
    "VulnImportResponse",
]
