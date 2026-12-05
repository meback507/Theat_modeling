"""API schemas for the feature-flagged IT Estate workspace (/api/v1/estate, FR-IT-*)."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from pydantic import BaseModel, Field

from tmp.estate.catalog import EstateOriginConflict, EstateScope, ProvenanceOrigin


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
