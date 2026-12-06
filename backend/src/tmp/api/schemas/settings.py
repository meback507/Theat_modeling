"""API schemas for platform settings (`/settings/*`) and audit queries (`/audit`).

Mirrors docs/spec/08-API-SPEC.md §8.
Requirements: FR-S-1, FR-S-2, FR-L-8, FR-A-5.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field

from tmp.core.model.platform_settings import (
    AdaptersSettingsUpdateInput,
    AdaptersSettingsViewDTO,
    FrameworkSettingsPayload,
    LLMBudgetSetting,
    LLMJobClassSetting,
    LLMProviderSetting,
    LLMProviderView,
    LLMSettingsUpdateInput,
    LLMSettingsViewDTO,
    LLMTestResultDTO,
    ReportBrandingSettingsPayload,
    RetentionSettingsPayload,
    RetentionSweepDTO,
)
from tmp.core.model.tenant_keys import (
    TenantKeyMetadataDTO,
    TenantKeyRotationResultDTO,
    TenantOpsSummaryDTO,
)

__all__ = [
    "AdaptersSettingsResponse",
    "AdaptersSettingsUpdateRequest",
    "AuditEntryResponse",
    "AuditListResponse",
    "FrameworkSettingsPayload",
    "LLMBudgetSetting",
    "LLMJobClassSetting",
    "LLMProviderSetting",
    "LLMProviderView",
    "LLMSettingsResponse",
    "LLMSettingsUpdateRequest",
    "LLMTestResponse",
    "ReportBrandingSettingsPayload",
    "RetentionSettingsPayload",
    "RetentionSweepRequest",
    "RetentionSweepResponse",
    "TenantKeyListResponse",
    "TenantKeyMetadataResponse",
    "TenantKeyRotationResponse",
    "TenantOpsSummaryResponse",
]

AdaptersSettingsUpdateRequest = AdaptersSettingsUpdateInput
AdaptersSettingsResponse = AdaptersSettingsViewDTO
LLMSettingsUpdateRequest = LLMSettingsUpdateInput
LLMSettingsResponse = LLMSettingsViewDTO
LLMTestResponse = LLMTestResultDTO
RetentionSweepResponse = RetentionSweepDTO
TenantKeyMetadataResponse = TenantKeyMetadataDTO
TenantKeyRotationResponse = TenantKeyRotationResultDTO
TenantOpsSummaryResponse = TenantOpsSummaryDTO


class RetentionSweepRequest(BaseModel):
    """Request payload triggering a tenant retention sweep (`FR-S-2`)."""

    dry_run: bool = True


class TenantKeyListResponse(BaseModel):
    """List of tenant DEK versions without key material (`FR-A-6`)."""

    items: list[TenantKeyMetadataResponse]


class AuditEntryResponse(BaseModel):
    """Single immutable audit entry (`08-API-SPEC.md` §8)."""

    id: int
    actor: uuid.UUID | None = None
    action: str
    target_kind: str | None = None
    target_id: uuid.UUID | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
    at: dt.datetime


class AuditListResponse(BaseModel):
    """Paginated immutable audit query result."""

    items: list[AuditEntryResponse]
    next_cursor: str | None = None
    total: int
    format: Literal["json"] = "json"
