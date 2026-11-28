"""API Pydantic schemas for Risk settings and 360 Coverage endpoints (08-API-SPEC.md §§5, 9).

Requirements: FR-T-6, FR-T-10.
"""

from __future__ import annotations

import uuid
from typing import Literal

from pydantic import BaseModel, Field, model_validator

from tmp.core.model.enums import Layer, Severity


class RiskSettingsPayload(BaseModel):
    """GET/PUT body for tenant risk scoring method & matrix thresholds (`08-API-SPEC.md` §9)."""

    method: Literal["qualitative_matrix", "dread", "cvss_like"] = "qualitative_matrix"
    critical_min: float = Field(default=20.0, ge=1.0, le=25.0)
    high_min: float = Field(default=12.0, ge=1.0, le=25.0)
    medium_min: float = Field(default=6.0, ge=1.0, le=25.0)
    low_min: float = Field(default=3.0, ge=1.0, le=25.0)
    override_matrix: dict[str, Severity] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_thresholds(self) -> RiskSettingsPayload:
        if not (self.low_min <= self.medium_min <= self.high_min <= self.critical_min):
            raise ValueError(
                "Thresholds must satisfy low_min <= medium_min <= high_min <= critical_min"
            )
        return self


class Coverage360LayerResponse(BaseModel):
    layer: Layer
    status: Literal["assessed", "partial", "not_assessed"]
    hatched: bool
    score: float
    target: int
    evidence_count: int
    fact_count: int
    unknown_fact_count: int
    threat_count: int
    verified_threat_count: int
    high_critical_count: int


class Coverage360MatrixResponse(BaseModel):
    version_id: uuid.UUID | None = None
    layers_assessed: int
    layers_partial: int
    layers_not_assessed: int
    total_evidence: int
    total_threats: int
    not_assessed_layers: list[Layer] = Field(default_factory=list)
    layers: list[Coverage360LayerResponse] = Field(default_factory=list)
