"""API Pydantic schemas for Export jobs, status, and download endpoints (08-API-SPEC.md §7).

Requirements: FR-O-1, FR-O-9.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from pydantic import BaseModel, Field


class ExportCreateRequest(BaseModel):
    format: str = Field(min_length=2, max_length=20)
    options: dict[str, Any] = Field(default_factory=dict)


class ExportCreateResponse(BaseModel):
    job_id: uuid.UUID
    status_url: str
    status: str
    format: str


class ExportStatusResponse(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    version_id: uuid.UUID
    run_id: uuid.UUID | None = None
    format: str
    status: str
    filename: str
    media_type: str
    sha256: str
    size_bytes: int
    download_url: str
    created_at: dt.datetime
    completed_at: dt.datetime | None = None
