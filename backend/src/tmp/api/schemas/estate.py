"""API schemas for the feature-flagged IT Estate workspace (/api/v1/estate, FR-IT-*)."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from pydantic import BaseModel, Field

from tmp.estate.catalog import EstateOriginConflict, EstateScope, ProvenanceOrigin
from tmp.estate.coverage import EstateAttackCoverageItem
from tmp.estate.paths import RankedAttackPath


class EstateCatalogResponse(BaseModel):
    node_types: list[str]
    edge_types: list[str]
    provenance_origins: list[str]
    opaque_app_notice: str


class EstateProjectCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    purpose: str | None = Field(default=None, max_length=2000)
    scope: dict[str, Any] = Field(default_factory=dict)
    exposure: str | None = Field(default=None, max_length=100)
    threat_actors: list[str] | None = None
    compliance: list[str] | None = None
    taxonomies: list[str] | None = None


class EstateProjectResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    kind: str
    name: str
    purpose: str | None
    estate_scope: EstateScope
    approach: str
    exposure: str | None
    data_sensitivity: list[str]
    threat_actors: list[str]
    compliance: list[str]
    methodology: str | None
    taxonomies: list[str]
    risk_method: str
    archived: bool
    created_by: uuid.UUID | None
    created_at: dt.datetime
    etag: str
    opaque_app_notice: str


class EstateProjectListResponse(BaseModel):
    items: list[EstateProjectResponse]
    next_cursor: str | None = None
    total: int | None = None
    opaque_app_notice: str


class EstateSourceResponse(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    source_kind: str
    origin: ProvenanceOrigin
    filename: str
    sha256: str
    size_bytes: int | None
    summary: dict[str, Any] = Field(default_factory=dict)
    created_by: uuid.UUID | None
    created_at: dt.datetime


class EstateSourceListResponse(BaseModel):
    items: list[EstateSourceResponse]


class EstateRunRequest(BaseModel):
    label: str | None = Field(default=None, max_length=120)


class EstateRunResponse(BaseModel):
    run_id: uuid.UUID
    version_id: uuid.UUID
    project_id: uuid.UUID
    sources_processed: int
    nodes_count: int
    edges_count: int
    facts_count: int
    opaque_app_count: int
    conflicts: list[EstateOriginConflict] = Field(default_factory=list)
    opaque_app_notice: str


class EstateAttackPathsResponse(BaseModel):
    project_id: uuid.UUID
    version_id: uuid.UUID
    engine: str
    total: int
    crown_jewel_targets: list[str]
    opaque_app_count: int
    opaque_app_notice: str
    items: list[RankedAttackPath] = Field(default_factory=list)


class EstateGraphNodeResponse(BaseModel):
    id: uuid.UUID
    stable_key: str
    node_type: str
    name: str
    layer: str | None
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: list[str] = Field(default_factory=list)


class EstateGraphEdgeResponse(BaseModel):
    id: uuid.UUID
    stable_key: str
    edge_type: str
    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    src_key: str
    dst_key: str
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: list[str] = Field(default_factory=list)


class EstateGraphFactResponse(BaseModel):
    id: uuid.UUID
    subject_key: str
    key: str
    value: Any
    status: str
    searched: list[str] | None = None
    evidence_refs: list[str] = Field(default_factory=list)


class EstateGraphResponse(BaseModel):
    project_id: uuid.UUID
    version_id: uuid.UUID
    nodes: list[EstateGraphNodeResponse] = Field(default_factory=list)
    edges: list[EstateGraphEdgeResponse] = Field(default_factory=list)
    facts: list[EstateGraphFactResponse] = Field(default_factory=list)
    conflicts: list[EstateOriginConflict] = Field(default_factory=list)
    opaque_app_count: int = 0
    opaque_app_notice: str


class EstateThreatItemResponse(BaseModel):
    path_id: str
    rank: int
    primary_output_kind: str
    title: str
    summary: str
    severity: str
    score: float
    hop_count: int
    path_keys: list[str]
    attack_techniques: list[str]
    evidence_refs: list[str]
    verified_controls_count: int
    unknown_controls_count: int


class EstateThreatListResponse(BaseModel):
    project_id: uuid.UUID
    version_id: uuid.UUID
    items: list[EstateThreatItemResponse] = Field(default_factory=list)
    total: int
    opaque_app_notice: str


class EstateCoverageMapResponse(BaseModel):
    project_id: uuid.UUID
    version_id: uuid.UUID
    total_techniques: int
    covered_count: int
    partial_count: int
    gap_count: int
    unknown_count: int
    opaque_app_count: int
    opaque_app_notice: str
    items: list[EstateAttackCoverageItem] = Field(default_factory=list)


class EstateExportCreateRequest(BaseModel):
    format: str = Field(default="md", min_length=2, max_length=20)
    version_id: uuid.UUID | None = None


class EstateExportResponse(BaseModel):
    export_id: uuid.UUID
    project_id: uuid.UUID
    version_id: uuid.UUID
    format: str
    filename: str
    media_type: str
    sha256: str
    size_bytes: int
    download_url: str
    content: str
    opaque_app_notice: str


class EstateAppLinkRequest(BaseModel):
    estate_node_key: str = Field(min_length=1, max_length=256)


class EstateAppLinkResponse(BaseModel):
    linked: bool
    app_project_id: uuid.UUID | None = None
    estate_project_id: uuid.UUID | None = None
    estate_project_name: str | None = None
    estate_node_key: str | None = None
    inherited_exposure: str | None = None
    inherited_path_count: int = 0
    inherited_threats: list[RankedAttackPath] = Field(default_factory=list)
    controls_gaps: list[str] = Field(default_factory=list)
    opaque_app_notice: str
