"""API schemas for the feature-flagged IT Estate workspace (/api/v1/estate, FR-IT-*)."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from pydantic import BaseModel, Field

from tmp.estate.catalog import EstateScope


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
