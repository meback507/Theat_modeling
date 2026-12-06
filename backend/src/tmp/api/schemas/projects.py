"""API Pydantic schemas for projects, members, inputs, completeness, rules, assumptions, questions.

Mirrors docs/spec/08-API-SPEC.md section 3.
Requirements: FR-P-1, FR-P-2, FR-P-3, FR-P-4, FR-P-5, FR-P-6, FR-P-8.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field

from tmp.core.model.enums import FactStatus, Layer, Role, SourceType


class MissingInputItemResponse(BaseModel):
    key: str
    label: str
    accepted_kinds: list[str]


class InputRequirementStatusResponse(BaseModel):
    key: str
    label: str
    accepted_kinds: list[str]
    satisfied: bool
    matched_input_ids: list[uuid.UUID] = Field(default_factory=list)


class ProjectCreateRequest(BaseModel):
    kind: Literal["application", "estate"] = "application"
    name: str = Field(min_length=1, max_length=200)
    purpose: str | None = Field(default=None, max_length=2000)
    scope: dict[str, Any] = Field(default_factory=dict)
    approach: Literal["code", "artifact", "shared"] | None = None
    exposure: str | None = Field(default=None, max_length=100)
    data_sensitivity: list[str] | None = None
    threat_actors: list[str] | None = None
    compliance: list[str] | None = None
    methodology: str | None = Field(default=None, max_length=100)
    taxonomies: list[str] | None = None
    risk_method: str = Field(default="qualitative_matrix", max_length=100)
    business_rules: list[str] | None = None


class ProjectUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    purpose: str | None = Field(default=None, max_length=2000)
    scope: dict[str, Any] | None = None
    approach: Literal["code", "artifact", "shared"] | None = None
    exposure: str | None = Field(default=None, max_length=100)
    data_sensitivity: list[str] | None = None
    threat_actors: list[str] | None = None
    compliance: list[str] | None = None
    methodology: str | None = Field(default=None, max_length=100)
    taxonomies: list[str] | None = None
    risk_method: str | None = Field(default=None, max_length=100)
    business_rules: list[str] | None = None


class ProjectResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    kind: str
    name: str
    purpose: str | None
    scope: dict[str, Any]
    approach: str
    exposure: str | None
    data_sensitivity: list[str]
    threat_actors: list[str]
    compliance: list[str]
    methodology: str | None
    taxonomies: list[str]
    risk_method: str
    business_rules: list[str]
    archived: bool
    created_by: uuid.UUID | None
    created_at: dt.datetime
    etag: str
    missing_mandatory: list[MissingInputItemResponse]
    ready_to_run: bool


class ProjectListResponse(BaseModel):
    items: list[ProjectResponse]
    next_cursor: str | None = None
    total: int | None = None


class ProjectMemberEntry(BaseModel):
    user_id: uuid.UUID
    role: Role


class ProjectMembersPutRequest(BaseModel):
    members: list[ProjectMemberEntry]


class ProjectMemberResponse(BaseModel):
    project_id: uuid.UUID
    user_id: uuid.UUID
    email: str | None
    name: str | None
    role: Role


class ProjectMembersResponse(BaseModel):
    items: list[ProjectMemberResponse]


class InputRepoRegisterRequest(BaseModel):
    kind: Literal["repo"] = "repo"
    url: str = Field(min_length=1, max_length=2048)
    ref: str = Field(default="main", min_length=1, max_length=256)
    token_ref: str | None = Field(default=None, max_length=256)
    approach: Literal["code", "artifact", "shared"] | None = None


class InputResponse(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    kind: str
    approach: str | None
    sha256: str
    size_bytes: int | None
    storage_uri: str
    meta: dict[str, Any]
    created_by: uuid.UUID | None
    created_at: dt.datetime
    deduplicated: bool


class InputListResponse(BaseModel):
    items: list[InputResponse]


class BusinessRulesPutRequest(BaseModel):
    rules: list[str]


class BusinessRulesResponse(BaseModel):
    rules: list[str]
    etag: str


class LayerCompletenessResponse(BaseModel):
    layer: Layer
    score: float
    evidence_count: int
    assessed: bool
    status: str


class CompletenessResponse(BaseModel):
    project_id: uuid.UUID
    approach: str
    ready_to_run: bool
    mandatory: list[InputRequirementStatusResponse]
    recommended: list[InputRequirementStatusResponse]
    missing_mandatory: list[MissingInputItemResponse]
    assessed_layers: int
    total_evidence: int
    layers: list[LayerCompletenessResponse]


class GapQuestionResponse(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    version_id: uuid.UUID | None
    question_text: str
    answer_type: str
    choices: list[Any]
    maps_to_fact_key: str
    subject_kind: str
    subject_id: uuid.UUID | None
    status: str
    answer_value: Any | None
    fact_id: uuid.UUID | None
    created_at: dt.datetime
    answered_at: dt.datetime | None


class GapQuestionsListResponse(BaseModel):
    items: list[GapQuestionResponse]


class GapQuestionAnswerRequest(BaseModel):
    answer: Any


class AssumptionResponse(BaseModel):
    id: uuid.UUID
    version_id: uuid.UUID
    fact_id: uuid.UUID
    key: str
    value: Any
    confidence: float
    status: FactStatus
    source_type: SourceType
    reason: str
    confirmed_by: uuid.UUID | None
    confirmed_at: dt.datetime | None


class AssumptionsListResponse(BaseModel):
    items: list[AssumptionResponse]


class RulePackPinRequest(BaseModel):
    pinned_combined_hash: str | None = Field(default=None, max_length=128)
    pinned_packs: dict[str, str] = Field(default_factory=dict)


class RulePackPinResponse(BaseModel):
    project_id: uuid.UUID
    pinned_combined_hash: str | None = None
    pinned_packs: dict[str, str] = Field(default_factory=dict)
