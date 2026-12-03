"""API Pydantic schemas for Threats Review Lifecycle and Requirements (08-API-SPEC.md §6).

Requirements: FR-R-1, FR-R-2, FR-R-6.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field

from tmp.core.model.enums import Layer, Severity, ThreatState, VerificationState


class ThreatTagResponse(BaseModel):
    scheme: str
    code: str


class ThreatControlResponse(BaseModel):
    control_id: str
    status: str | None = None
    evidence_fact_id: uuid.UUID | None = None
    standard_refs: list[str] = Field(default_factory=list)


class ThreatEvidenceResponse(BaseModel):
    id: uuid.UUID
    kind: str
    ref: str
    range: dict[str, Any] | None = None
    input_id: uuid.UUID | None = None
    content_hash: str | None = None
    excerpt_redacted: str | None = None


class ThreatFactResponse(BaseModel):
    id: uuid.UUID
    key: str
    value: Any
    status: str
    confidence: float
    layer: Layer | None = None


class ThreatTestCaseResponse(BaseModel):
    id: uuid.UUID
    threat_id: uuid.UUID
    kind: str | None = None
    title: str | None = None
    spec: dict[str, Any] = Field(default_factory=dict)
    status: str = "draft"


class ThreatTestCaseListResponse(BaseModel):
    items: list[ThreatTestCaseResponse] = Field(default_factory=list)


class CommentResponse(BaseModel):
    id: uuid.UUID
    target_kind: str
    target_id: uuid.UUID
    author: uuid.UUID | None = None
    author_name: str | None = None
    author_email: str | None = None
    body: str
    mentions: list[uuid.UUID] = Field(default_factory=list)
    created_at: dt.datetime


class CommentListResponse(BaseModel):
    items: list[CommentResponse] = Field(default_factory=list)


class CommentCreateRequest(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class RequirementResponse(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    threat_id: uuid.UUID | None = None
    title: str
    body: str | None = None
    standard_ref: str | None = None
    status: str
    owner: uuid.UUID | None = None
    due_date: dt.date | None = None


class RequirementListResponse(BaseModel):
    items: list[RequirementResponse] = Field(default_factory=list)


class RequirementCreateRequest(BaseModel):
    threat_id: uuid.UUID | None = None
    title: str = Field(min_length=1, max_length=300)
    body: str | None = Field(default=None, max_length=4000)
    standard_ref: str | None = Field(default=None, max_length=200)
    owner: uuid.UUID | None = None
    due_date: dt.date | None = None


class RequirementPatchRequest(BaseModel):
    requirement_id: uuid.UUID
    title: str | None = Field(default=None, min_length=1, max_length=300)
    body: str | None = Field(default=None, max_length=4000)
    standard_ref: str | None = Field(default=None, max_length=200)
    status: Literal["open", "in_progress", "done", "wont_fix"] | None = None
    owner: uuid.UUID | None = None
    due_date: dt.date | None = None


class ThreatSummaryResponse(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    version_id: uuid.UUID
    threat_key: str
    title: str
    scenario: str
    weakness_class: str | None = None
    attack_vector: str | None = None
    layer: Layer
    state: ThreatState
    verification: VerificationState
    confidence: float
    likelihood: int | None = None
    impact: int | None = None
    risk_score: float | None = None
    risk_level: Severity | None = None
    residual_risk: Severity | None = None
    unconfirmed_model: bool = False
    assignee: uuid.UUID | None = None
    due_date: dt.date | None = None
    tags: list[ThreatTagResponse] = Field(default_factory=list)
    created_at: dt.datetime


class ThreatDetailResponse(ThreatSummaryResponse):
    risk_factors: dict[str, Any] | None = None
    risk_rationale: str | None = None
    risk_override: dict[str, Any] | None = None
    target_ids: list[uuid.UUID] = Field(default_factory=list)
    evidence: list[ThreatEvidenceResponse] = Field(default_factory=list)
    facts: list[ThreatFactResponse] = Field(default_factory=list)
    controls: list[ThreatControlResponse] = Field(default_factory=list)
    requirements: list[RequirementResponse] = Field(default_factory=list)
    test_cases: list[ThreatTestCaseResponse] = Field(default_factory=list)
    comments: list[CommentResponse] = Field(default_factory=list)


class ThreatListResponse(BaseModel):
    items: list[ThreatSummaryResponse] = Field(default_factory=list)
    next_cursor: str | None = None
    total: int = 0


class RiskOverrideRequestPayload(BaseModel):
    likelihood: int | None = Field(default=None, ge=1, le=5)
    impact: int | None = Field(default=None, ge=1, le=5)
    factors: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=2000)


class ThreatPatchRequest(BaseModel):
    state: ThreatState | None = None
    reason: str | None = Field(default=None, max_length=2000)
    expires_on: dt.date | None = None
    assignee: uuid.UUID | None = None
    clear_assignee: bool = False
    due_date: dt.date | None = None
    risk_override: RiskOverrideRequestPayload | None = None


class RiskAcceptRequest(BaseModel):
    expires_on: dt.date
    reason: str = Field(max_length=2000)


class ThreatBulkRequest(BaseModel):
    ids: list[uuid.UUID] = Field(min_length=1, max_length=500)
    action: Literal["set_state", "state", "assign", "set_assignee", "set_due_date", "due_date"]
    value: Any = None
    reason: str | None = Field(default=None, max_length=2000)
    expires_on: dt.date | None = None


class ThreatBulkResponse(BaseModel):
    updated_count: int
    updated_ids: list[uuid.UUID] = Field(default_factory=list)
    action: str


class AttackTreeNodeResponse(BaseModel):
    node_id: str
    kind: Literal["goal", "and_gate", "or_gate", "leaf_condition", "mitigation"]
    label: str
    weakness_class: str | None = None
    status: Literal["satisfied", "open", "mitigated", "unknown"]
    evidence_refs: list[str] = Field(default_factory=list)
    fact_keys: list[str] = Field(default_factory=list)
    control_id: str | None = None
    children: list[AttackTreeNodeResponse] = Field(default_factory=list)


class ThreatAttackTreeResponse(BaseModel):
    threat_id: uuid.UUID
    threat_key: str
    root: AttackTreeNodeResponse
    summary: dict[str, Any] = Field(default_factory=dict)
    mermaid_diagram: str


class PastaStageSummaryResponse(BaseModel):
    stage_number: int
    stage_id: str
    code: str
    title: str
    objective: str
    element_count: int = 0
    threat_count: int = 0
    highlights: list[str] = Field(default_factory=list)
    threat_keys: list[str] = Field(default_factory=list)


class PastaWorkflowResponse(BaseModel):
    methodology: str
    stages: list[PastaStageSummaryResponse] = Field(default_factory=list)
