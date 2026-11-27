"""Canonical domain entities for nodes, edges, facts, and provenance envelopes.

Requirements: FR-M-1, FR-M-2, FR-M-3.
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from tmp.core.common.exceptions import ProvenanceValidationError
from tmp.core.model.enums import (
    ConfidenceBand,
    FactStatus,
    Layer,
    SourceType,
    confidence_band_for,
)
from tmp.core.model.provenance import EvidenceInput, validate_fact_provenance


class ProvenanceSource(BaseModel):
    """Extractor or human origin metadata attached to a provenance envelope."""

    model_config = ConfigDict(frozen=True)

    type: SourceType
    extractor: str | None = None
    extractor_version: str | None = None


class ProvenanceEnvelope(BaseModel):
    """Unified provenance envelope enforced across model facts and elements (FR-M-2)."""

    model_config = ConfigDict(frozen=True)

    source: ProvenanceSource
    evidence: list[EvidenceInput] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    status: FactStatus
    searched: list[str] | None = None
    first_seen_version: uuid.UUID | None = None
    last_seen_version: uuid.UUID | None = None

    @property
    def band(self) -> ConfidenceBand:
        """Compute confidence band from numeric score."""
        return confidence_band_for(self.confidence)

    @model_validator(mode="after")
    def _validate_evidence_or_unknown(self) -> ProvenanceEnvelope:
        if self.status == FactStatus.UNKNOWN:
            if self.searched is None:
                raise ProvenanceValidationError(
                    "Provenance with status 'unknown' requires a non-null searched list"
                )
        elif len(self.evidence) == 0:
            raise ProvenanceValidationError(
                f"Provenance with status '{self.status.value}' requires at least one evidence item"
            )
        return self


class Node(BaseModel):
    """Canonical architecture graph node (FR-M-1, FR-M-3)."""

    id: uuid.UUID
    version_id: uuid.UUID
    stable_key: str = Field(min_length=1)
    type: str = Field(min_length=1)
    name: str = Field(min_length=1)
    parent_node_id: uuid.UUID | None = None
    attrs: dict[str, Any] = Field(default_factory=dict)
    content_hash: str = Field(min_length=1)
    layer: Layer | None = None
    evidence: list[EvidenceInput] = Field(default_factory=list)


class Edge(BaseModel):
    """Canonical architecture graph directed edge (FR-M-1, FR-M-3)."""

    id: uuid.UUID
    version_id: uuid.UUID
    stable_key: str = Field(min_length=1)
    type: str = Field(min_length=1)
    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    attrs: dict[str, Any] = Field(default_factory=dict)
    content_hash: str = Field(min_length=1)
    evidence: list[EvidenceInput] = Field(default_factory=list)


class Fact(BaseModel):
    """Evidence-backed canonical security fact attached to a model subject (FR-M-1, FR-M-2)."""

    id: uuid.UUID
    version_id: uuid.UUID
    subject_kind: Literal["node", "edge", "project"]
    subject_id: uuid.UUID
    key: str = Field(min_length=1)
    value: Any
    layer: Layer | None = None
    locked: bool = False
    provenance: ProvenanceEnvelope

    @model_validator(mode="after")
    def _validate_provenance_rules(self) -> Fact:
        validate_fact_provenance(
            status=self.provenance.status,
            value=self.value,
            evidence=self.provenance.evidence,
            searched=self.provenance.searched,
        )
        return self
