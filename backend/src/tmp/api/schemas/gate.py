"""API Pydantic schemas for Model & Confirmation Gate endpoints (`08-API-SPEC.md` §5).

Requirements: FR-G-1, FR-G-2, FR-G-3, FR-G-4, FR-G-5, FR-M-3.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from tmp.core.model.diff import (
    ChangedEdgeDiff,
    ChangedFactDiff,
    ChangedNodeDiff,
    ChangedThreatDiff,
    DiffEdgeSnapshot,
    DiffFactSnapshot,
    DiffNodeSnapshot,
    DiffSummary,
    DiffThreatSnapshot,
)
from tmp.core.model.enums import ConfidenceBand, FactStatus, Layer, SourceType


class EvidenceSnapshotResponse(BaseModel):
    kind: str
    ref: str
    range: dict[str, Any] | None = None
    input_id: uuid.UUID | None = None
    content_hash: str | None = None
    excerpt_redacted: str | None = None


class GateFactSnapshotResponse(BaseModel):
    id: uuid.UUID
    subject_kind: str
    subject_id: uuid.UUID
    key: str
    value: Any
    source_type: SourceType
    extractor: str | None = None
    confidence: float
    band: ConfidenceBand
    status: FactStatus
    searched: list[str] | None = None
    layer: Layer | None = None
    locked: bool


class GateNodeSnapshotResponse(BaseModel):
    id: uuid.UUID
    stable_key: str
    type: str
    name: str
    parent_node_id: uuid.UUID | None = None
    layer: Layer | None = None
    attrs: dict[str, Any] = Field(default_factory=dict)


class GateItemResponse(BaseModel):
    id: uuid.UUID
    run_id: uuid.UUID
    version_id: uuid.UUID
    fact_id: uuid.UUID | None = None
    node_id: uuid.UUID | None = None
    reason: str
    priority: float
    state: str
    resolved_by: uuid.UUID | None = None
    resolved_at: dt.datetime | None = None
    fact: GateFactSnapshotResponse | None = None
    node: GateNodeSnapshotResponse | None = None
    evidence: list[EvidenceSnapshotResponse] = Field(default_factory=list)


class GateQueueResponse(BaseModel):
    version_id: uuid.UUID
    is_confirmed: bool
    open_count: int
    total_count: int
    items: list[GateItemResponse] = Field(default_factory=list)


class GateItemResolveRequest(BaseModel):
    action: Literal["confirm", "edit", "reject", "unknown"]
    value: Any = None
    note: str | None = Field(default=None, max_length=2000)


class BulkConfirmRequest(BaseModel):
    min_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    undo_token: str | None = Field(default=None, min_length=1, max_length=200)

    @model_validator(mode="after")
    def _validate_mode(self) -> BulkConfirmRequest:
        if self.undo_token is None and self.min_confidence is None:
            raise ValueError("Provide either min_confidence or undo_token")
        return self


class BulkConfirmResponse(BaseModel):
    version_id: uuid.UUID
    confirmed_count: int = 0
    undone_count: int = 0
    undo_token: str | None = None
    expires_at: dt.datetime | None = None


class GateApproveRequest(BaseModel):
    skip: bool = False


class GateApproveResponse(BaseModel):
    version_id: uuid.UUID
    run_id: uuid.UUID | None = None
    is_confirmed: bool
    unconfirmed_model: bool
    skipped: bool
    dispatched_post_gate: bool = False


class ModelVersionSummaryResponse(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    parent_id: uuid.UUID | None = None
    run_id: uuid.UUID | None = None
    label: str | None = None
    is_confirmed: bool
    completeness: dict[str, Any] = Field(default_factory=dict)
    coverage_report: dict[str, Any] = Field(default_factory=dict)
    open_gate_items: int = 0
    created_at: dt.datetime


class ModelVersionListResponse(BaseModel):
    items: list[ModelVersionSummaryResponse] = Field(default_factory=list)


class EdgeSummaryResponse(BaseModel):
    id: uuid.UUID
    stable_key: str
    type: str
    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    attrs: dict[str, Any] = Field(default_factory=dict)


class ModelGraphResponse(BaseModel):
    version_id: uuid.UUID
    nodes: list[GateNodeSnapshotResponse] = Field(default_factory=list)
    edges: list[EdgeSummaryResponse] = Field(default_factory=list)


class NodeDetailResponse(BaseModel):
    version_id: uuid.UUID
    node: GateNodeSnapshotResponse
    facts: list[GateFactSnapshotResponse] = Field(default_factory=list)
    evidence: list[EvidenceSnapshotResponse] = Field(default_factory=list)
    linked_threat_ids: list[uuid.UUID] = Field(default_factory=list)


class FactListResponse(BaseModel):
    items: list[GateFactSnapshotResponse] = Field(default_factory=list)


class FactPatchRequest(BaseModel):
    value: Any
    note: str | None = Field(default=None, max_length=2000)


class VersionDiffResponse(BaseModel):
    """Canonical node, fact, edge, and threat diff between versions A and B (FR-M-4, FR-R-4)."""

    version_a_id: uuid.UUID
    version_b_id: uuid.UUID
    added_nodes: list[DiffNodeSnapshot] = Field(default_factory=list)
    removed_nodes: list[DiffNodeSnapshot] = Field(default_factory=list)
    changed_nodes: list[ChangedNodeDiff] = Field(default_factory=list)
    unchanged_node_keys: list[str] = Field(default_factory=list)
    added_edges: list[DiffEdgeSnapshot] = Field(default_factory=list)
    removed_edges: list[DiffEdgeSnapshot] = Field(default_factory=list)
    changed_edges: list[ChangedEdgeDiff] = Field(default_factory=list)
    added_facts: list[DiffFactSnapshot] = Field(default_factory=list)
    removed_facts: list[DiffFactSnapshot] = Field(default_factory=list)
    changed_facts: list[ChangedFactDiff] = Field(default_factory=list)
    new_threats: list[DiffThreatSnapshot] = Field(default_factory=list)
    changed_threats: list[ChangedThreatDiff] = Field(default_factory=list)
    resolved_threats: list[ChangedThreatDiff] = Field(default_factory=list)
    reopened_threats: list[ChangedThreatDiff] = Field(default_factory=list)
    unchanged_threat_keys: list[str] = Field(default_factory=list)
    summary: DiffSummary


class DesignVsCodeFindingResponse(BaseModel):
    finding_id: str
    category: str
    severity: str
    subject_signature: str
    code_ref: str | None = None
    design_ref: str | None = None
    fact_key: str | None = None
    design_value: str | None = None
    code_value: str | None = None
    summary: str


class HybridDriftReportResponse(BaseModel):
    version_id: uuid.UUID | None = None
    drift_count: int
    undocumented_code_count: int
    unimplemented_design_count: int
    fact_drift_count: int
    flow_drift_count: int
    findings: list[DesignVsCodeFindingResponse] = Field(default_factory=list)
