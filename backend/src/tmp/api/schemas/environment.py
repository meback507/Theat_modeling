"""API Pydantic schemas for version Environment Profile endpoints.

Mirrors docs/spec/08-API-SPEC.md section 5 (`/versions/{vid}/environment`).
Requirements: FR-E-1, FR-E-2, FR-E-3, FR-M-2.
"""

from __future__ import annotations

import uuid
from typing import Any

from pydantic import BaseModel, Field

from tmp.api.schemas.projects import GapQuestionResponse
from tmp.core.model.enums import ConfidenceBand, SourceType


class EnvironmentEvidenceResponse(BaseModel):
    kind: str
    ref: str
    range: dict[str, Any] | None = None
    input_id: uuid.UUID | None = None
    content_hash: str | None = None
    excerpt_redacted: str | None = None


class EnvironmentFieldResponse(BaseModel):
    field_key: str
    label: str
    fact_key: str
    status: str
    value: Any | None = None
    source_type: SourceType | None = None
    extractor: str | None = None
    confidence: float | None = None
    band: ConfidenceBand | None = None
    subject_stable_key: str | None = None
    evidence: list[EnvironmentEvidenceResponse] = Field(default_factory=list)
    searched: list[str] | None = None
    open_question_id: uuid.UUID | None = None


class EnvironmentItemResponse(BaseModel):
    node_id: uuid.UUID
    stable_key: str
    name: str
    attrs: dict[str, Any] = Field(default_factory=dict)
    fact_keys: list[str] = Field(default_factory=list)


class EnvironmentProfileResponse(BaseModel):
    project_id: uuid.UUID
    version_id: uuid.UUID
    standalone: bool = True
    populated_fields: int
    total_fields: int
    missing_fields: list[str] = Field(default_factory=list)
    fields: list[EnvironmentFieldResponse] = Field(default_factory=list)
    env_items: list[EnvironmentItemResponse] = Field(default_factory=list)
    open_questions: list[GapQuestionResponse] = Field(default_factory=list)
