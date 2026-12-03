"""API schemas for optional Jira, DefectDojo & SonarQube adapter sync (`FR-O-7`, `FR-X-15`)."""

from __future__ import annotations

import uuid
from typing import Literal

from pydantic import BaseModel, Field

from tmp.adapters.http_base import NormalizedExternalFinding


class JiraSyncRequest(BaseModel):
    version_id: uuid.UUID
    linked_keys: dict[str, str] = Field(default_factory=dict)
    local_updated_ids: list[str] = Field(default_factory=list)
    push_missing: bool = True
    apply_pull_updates: bool = True


class JiraSyncResponse(BaseModel):
    created_keys: dict[str, str] = Field(default_factory=dict)
    pushed_transitions_count: int = 0
    applied_state_updates: int = 0
    pull_updates: list[dict[str, str]] = Field(default_factory=list)
    unchanged_count: int = 0


class DefectDojoSyncRequest(BaseModel):
    mode: Literal["push", "pull"]
    version_id: uuid.UUID | None = None
    engagement_id: int | None = Field(default=None, ge=1)
    snapshot_id: uuid.UUID | None = None
    import_to_vuln: bool = True
    active_only: bool = True


class DefectDojoSyncResponse(BaseModel):
    mode: str
    engagement_id: int
    pushed_test_id: int | None = None
    pushed_count: int = 0
    findings: list[NormalizedExternalFinding] = Field(default_factory=list)
    vuln_import_id: uuid.UUID | None = None
    imported_findings_count: int = 0


class SonarQubePullRequest(BaseModel):
    snapshot_id: uuid.UUID | None = None
    import_to_vuln: bool = True
    types: str = "VULNERABILITY,SECURITY_HOTSPOT"
    page_size: int = Field(default=100, ge=1, le=500)


class SonarQubePullResponse(BaseModel):
    project_key: str
    findings: list[NormalizedExternalFinding] = Field(default_factory=list)
    vuln_import_id: uuid.UUID | None = None
    imported_findings_count: int = 0
