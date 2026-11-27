"""API Pydantic schemas for pipeline runs, stage telemetry, coverage report, and actions.

Mirrors docs/spec/08-API-SPEC.md section 4.
Requirements: NFR-6, FR-L-6, FR-C-11.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field

from tmp.core.model.enums import RunStatus


class RunStartRequest(BaseModel):
    approach: Literal["code", "artifact", "shared"] | None = None
    input_ids: list[uuid.UUID] | None = None
    config: dict[str, Any] = Field(default_factory=dict)
    baseline_version_id: uuid.UUID | None = None


class RunStartResponse(BaseModel):
    run_id: uuid.UUID
    status_url: str
    status: RunStatus
    approach: str


class RunStageResponse(BaseModel):
    id: uuid.UUID
    run_id: uuid.UUID
    stage: str
    status: str
    input_hash: str | None
    started_at: dt.datetime | None
    ended_at: dt.datetime | None
    counts: dict[str, Any]
    tokens_in: int
    tokens_out: int
    cost_usd: float
    warnings: list[Any]


class RunResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    project_id: uuid.UUID
    approach: str
    status: RunStatus
    config: dict[str, Any]
    baseline_version_id: uuid.UUID | None
    result_version_id: uuid.UUID | None
    tokens_in: int
    tokens_out: int
    cost_usd: float
    error: dict[str, Any] | None
    created_by: uuid.UUID | None
    created_at: dt.datetime
    finished_at: dt.datetime | None
    stages: list[RunStageResponse] = Field(default_factory=list)
    counts_summary: dict[str, int] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)


class RunListResponse(BaseModel):
    items: list[RunResponse]
    next_cursor: str | None = None
    total: int | None = None


class RunStageListResponse(BaseModel):
    items: list[RunStageResponse]


class RetryStageRequest(BaseModel):
    stage: str = Field(min_length=1, max_length=100)


class CoverageReportResponse(BaseModel):
    run_id: uuid.UUID
    version_id: uuid.UUID | None
    adapter_pct: float
    generic_pct: float
    llm_pct: float
    unresolved_pct: float
    total_entry_points: int
    raw: dict[str, Any] = Field(default_factory=dict)
