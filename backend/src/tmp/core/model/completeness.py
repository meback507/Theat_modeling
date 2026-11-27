"""Evidence-driven 9-layer completeness calculator.

Requirements: FR-P-5, FR-T-10.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict

from tmp.core.common.config import load_settings
from tmp.core.model.entities import Fact
from tmp.core.model.enums import Layer
from tmp.core.model.hashing import canonical_json
from tmp.core.model.provenance import EvidenceInput

CompletenessStatus = Literal["assessed", "partial", "not_assessed"]


class LayerCompleteness(BaseModel):
    """Evidence-backed completeness summary for a single 360 layer."""

    model_config = ConfigDict(frozen=True)

    layer: Layer
    score: float
    evidence_count: int
    assessed: bool
    status: CompletenessStatus


class CompletenessReport(BaseModel):
    """Aggregate completeness matrix across all nine 360 architecture layers."""

    assessed_layers: int
    total_evidence: int
    layers: dict[Layer, LayerCompleteness]

    def to_json_dict(self) -> dict[str, object]:
        """Serialize into a JSONB-storable structure keyed by layer string values."""
        return {
            "assessed_layers": self.assessed_layers,
            "total_evidence": self.total_evidence,
            "layers": {
                layer.value: entry.model_dump(mode="json") for layer, entry in self.layers.items()
            },
        }


def _evidence_signature(owner_id: uuid.UUID, item: EvidenceInput) -> str:
    return canonical_json(
        {
            "owner_id": str(owner_id),
            "kind": item.kind,
            "ref": item.ref,
            "range": item.range,
            "input_id": str(item.input_id) if item.input_id else None,
            "content_hash": item.content_hash,
        }
    )


def _resolve_targets(target_per_layer: dict[Layer, int] | None) -> dict[Layer, int]:
    model_cfg = load_settings().model
    default_target = max(1, model_cfg.default_layer_evidence_target)
    targets: dict[Layer, int] = {}
    for layer in Layer:
        if target_per_layer is not None and layer in target_per_layer:
            targets[layer] = max(1, target_per_layer[layer])
        else:
            configured = model_cfg.layer_evidence_targets.get(layer.value, default_target)
            targets[layer] = max(1, configured)
    return targets


def calculate_completeness(
    *,
    facts: Sequence[Fact],
    evidence: Sequence[tuple[uuid.UUID, EvidenceInput]],
    target_per_layer: dict[Layer, int] | None = None,
) -> CompletenessReport:
    """Compute 9-layer completeness solely from evidence counts, never LLM confidence (FR-P-5)."""
    targets = _resolve_targets(target_per_layer)
    fact_layers: dict[uuid.UUID, Layer] = {
        fact.id: fact.layer for fact in facts if fact.layer is not None
    }

    seen_signatures: set[str] = set()
    layer_counts: dict[Layer, int] = {layer: 0 for layer in Layer}

    def _record(owner_id: uuid.UUID, item: EvidenceInput) -> None:
        sig = _evidence_signature(owner_id, item)
        if sig in seen_signatures:
            return
        seen_signatures.add(sig)
        layer = fact_layers.get(owner_id)
        if layer is not None:
            layer_counts[layer] += 1

    for owner_id, item in evidence:
        _record(owner_id, item)

    for fact in facts:
        for item in fact.provenance.evidence:
            _record(fact.id, item)

    layers_report: dict[Layer, LayerCompleteness] = {}
    assessed_layers = 0
    for layer in Layer:
        cnt = layer_counts[layer]
        target = targets[layer]
        if cnt == 0:
            layers_report[layer] = LayerCompleteness(
                layer=layer,
                score=0.0,
                evidence_count=0,
                assessed=False,
                status="not_assessed",
            )
            continue

        assessed_layers += 1
        score = round(min(1.0, cnt / target), 4)
        status: CompletenessStatus = "assessed" if cnt >= target else "partial"
        layers_report[layer] = LayerCompleteness(
            layer=layer,
            score=score,
            evidence_count=cnt,
            assessed=True,
            status=status,
        )

    return CompletenessReport(
        assessed_layers=assessed_layers,
        total_evidence=len(seen_signatures),
        layers=layers_report,
    )
