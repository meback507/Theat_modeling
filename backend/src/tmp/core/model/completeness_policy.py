"""Mandatory/recommended input policy and business-rule validation helpers.

Requirements: FR-P-2, FR-P-4, FR-P-5.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from tmp.core.common.config import ProjectInputPolicySettings, load_settings
from tmp.core.common.exceptions import ValidationError


class InputRequirementStatus(BaseModel):
    """Status of one mandatory or recommended project input category."""

    model_config = ConfigDict(frozen=True)

    key: str
    label: str
    accepted_kinds: list[str]
    satisfied: bool
    matched_input_ids: list[uuid.UUID] = Field(default_factory=list)


class MissingInputItem(BaseModel):
    """Actionable missing mandatory input descriptor returned by FR-P-2 checks."""

    model_config = ConfigDict(frozen=True)

    key: str
    label: str
    accepted_kinds: list[str]


class ApproachCompletenessEvaluation(BaseModel):
    """Aggregate mandatory and recommended input readiness for a project approach."""

    approach: str
    mandatory: list[InputRequirementStatus]
    recommended: list[InputRequirementStatus]
    missing_mandatory: list[MissingInputItem]
    ready_to_run: bool


def evaluate_input_requirements(
    *,
    approach: str,
    present_kinds: set[str] | Mapping[str, Sequence[uuid.UUID]],
    policy: ProjectInputPolicySettings | None = None,
) -> ApproachCompletenessEvaluation:
    """Evaluate mandatory and recommended inputs for the given approach (FR-P-2)."""
    active_policy = policy or load_settings().project_inputs
    approach_cfg = active_policy.approaches.get(approach)
    kind_ids: dict[str, list[uuid.UUID]]
    if isinstance(present_kinds, Mapping):
        kind_ids = {k: list(v) for k, v in present_kinds.items()}
    else:
        kind_ids = {k: [] for k in present_kinds}

    if approach_cfg is None:
        return ApproachCompletenessEvaluation(
            approach=approach,
            mandatory=[],
            recommended=[],
            missing_mandatory=[],
            ready_to_run=True,
        )

    mandatory_statuses: list[InputRequirementStatus] = []
    missing_mandatory: list[MissingInputItem] = []
    for req in approach_cfg.mandatory:
        matched: list[uuid.UUID] = []
        satisfied = False
        for k in req.accepted_kinds:
            if k in kind_ids:
                satisfied = True
                matched.extend(kind_ids[k])
        mandatory_statuses.append(
            InputRequirementStatus(
                key=req.key,
                label=req.label,
                accepted_kinds=list(req.accepted_kinds),
                satisfied=satisfied,
                matched_input_ids=matched,
            )
        )
        if not satisfied:
            missing_mandatory.append(
                MissingInputItem(
                    key=req.key,
                    label=req.label,
                    accepted_kinds=list(req.accepted_kinds),
                )
            )

    recommended_statuses: list[InputRequirementStatus] = []
    for req in approach_cfg.recommended:
        matched_rec: list[uuid.UUID] = []
        satisfied_rec = False
        for k in req.accepted_kinds:
            if k in kind_ids:
                satisfied_rec = True
                matched_rec.extend(kind_ids[k])
        recommended_statuses.append(
            InputRequirementStatus(
                key=req.key,
                label=req.label,
                accepted_kinds=list(req.accepted_kinds),
                satisfied=satisfied_rec,
                matched_input_ids=matched_rec,
            )
        )

    return ApproachCompletenessEvaluation(
        approach=approach,
        mandatory=mandatory_statuses,
        recommended=recommended_statuses,
        missing_mandatory=missing_mandatory,
        ready_to_run=len(missing_mandatory) == 0,
    )


def validate_business_rules_list(
    rules: Sequence[Any],
    *,
    policy: ProjectInputPolicySettings | None = None,
) -> list[str]:
    """Validate and normalize project business invariants up to configured limit (FR-P-4)."""
    active_policy = policy or load_settings().project_inputs
    limit = max(1, active_policy.max_business_rules)
    if len(rules) > limit:
        raise ValidationError(
            f"Business rules exceed maximum of {limit} items",
            details=[{"field": "rules", "issue": f"max_items:{limit}"}],
        )

    normalized: list[str] = []
    for idx, item in enumerate(rules):
        if not isinstance(item, str) or not item.strip():
            raise ValidationError(
                "Each business rule must be a non-empty string",
                details=[{"field": f"rules.{idx}", "issue": "non_empty_string"}],
            )
        normalized.append(item.strip())
    return normalized
