"""Provenance validation helpers enforcing evidence-or-unknown and searched rules.

Requirements: FR-M-1, FR-C-12.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field

from tmp.core.common.exceptions import ProvenanceValidationError
from tmp.core.model.enums import FactStatus

EvidenceKind = Literal["file", "diagram", "document", "answer", "scanner"]


class EvidenceInput(BaseModel):
    """Input specification for an evidence record attached to a fact, threat, or element."""

    kind: EvidenceKind
    ref: str = Field(min_length=1)
    range: dict[str, Any] | None = None
    input_id: uuid.UUID | None = None
    content_hash: str | None = None
    excerpt_redacted: str | None = Field(default=None, max_length=600)


def validate_fact_provenance(
    *,
    status: FactStatus,
    value: Any,
    evidence: Sequence[EvidenceInput],
    searched: Sequence[str] | None,
) -> None:
    """Validate that a fact carries evidence unless status is unknown with searched present,
    and that absent (False) controls include a non-empty searched list.
    """
    if status == FactStatus.UNKNOWN:
        if searched is None:
            raise ProvenanceValidationError(
                "Fact with status 'unknown' requires a non-null searched list"
            )
    elif len(evidence) == 0:
        raise ProvenanceValidationError(
            f"Fact with status '{status.value}' requires at least one evidence item"
        )

    if value is False and (searched is None or len(searched) == 0):
        raise ProvenanceValidationError(
            "Fact stating a control is absent (false) requires a non-empty searched list"
        )


def validate_threat_evidence(*, evidence: Sequence[EvidenceInput]) -> None:
    """Validate that a threat cites at least one evidence record."""
    if len(evidence) == 0:
        raise ProvenanceValidationError("Threat requires at least one evidence item")
