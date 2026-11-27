"""Pydantic schemas for evaluation gold models, predicted outputs, and run results.

Requirements: FR-H-1, FR-H-2.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from eval.thresholds import ThresholdViolation


class GoldEntryPoint(BaseModel):
    """Gold expected entry point and authentication/authorization expectation."""

    stable_key: str = Field(min_length=1)
    method: str | None = None
    path: str | None = None
    authn_required: bool | Literal["unknown"]
    authz_check: str | bool | Literal["unknown"] | None = None


class GoldFact(BaseModel):
    """Additional gold architectural or security fact."""

    subject_key: str = Field(min_length=1)
    key: str = Field(min_length=1)
    value: Any


class GoldDataStore(BaseModel):
    """Gold expected datastore and enclosing trust boundary."""

    stable_key: str = Field(min_length=1)
    trust_boundary: str = Field(min_length=1)
    data_classes: list[str] = Field(default_factory=list)


class GoldModel(BaseModel):
    """Human-verified benchmark model ground truth (eval/gold/<app>/model.json)."""

    app: str = Field(min_length=1)
    stack: str = "adapter"
    boundaries: list[str] = Field(default_factory=list)
    entry_points: list[GoldEntryPoint] = Field(default_factory=list)
    data_stores: list[GoldDataStore] = Field(default_factory=list)
    facts: list[GoldFact] = Field(default_factory=list)
    known_evidence_refs: list[str] = Field(default_factory=list)


class GoldThreat(BaseModel):
    """Gold human-labeled threat matched by (target, weakness_class)."""

    target: str = Field(min_length=1)
    weakness_class: str = Field(min_length=1)
    threat_key: str | None = None
    attack_vector: str | None = None
    title: str | None = None


class GoldThreatsFile(BaseModel):
    """Gold threat list container (eval/gold/<app>/threats.json)."""

    app: str = Field(min_length=1)
    threats: list[GoldThreat] = Field(default_factory=list)


class GoldFindingLabel(BaseModel):
    """Vulnerability Context ground-truth finding label (findings_labels.json)."""

    finding_id: str = Field(min_length=1)
    label: Literal["exploitable", "not_exploitable", "unknown"]
    reason: str | None = None
    expected_element_key: str = Field(min_length=1)
    expected_group_id: str = Field(min_length=1)


class GoldFindingsLabelsFile(BaseModel):
    """Container for labeled scanner findings (eval/gold/<app>/findings_labels.json)."""

    app: str = Field(min_length=1)
    findings: list[GoldFindingLabel] = Field(default_factory=list)


class EvidenceRef(BaseModel):
    """Evidence citation produced by an analyzed model or threat output."""

    kind: str = Field(min_length=1)
    ref: str = Field(min_length=1)
    start_line: int | None = None
    end_line: int | None = None
    evidence_id: str | None = None


class PredictedFact(BaseModel):
    """Predicted fact emitted for evaluation."""

    subject_key: str = Field(min_length=1)
    key: str = Field(min_length=1)
    value: Any
    status: str = Field(min_length=1)
    searched: list[str] | None = None
    evidence: list[EvidenceRef] = Field(default_factory=list)


class PredictedThreat(BaseModel):
    """Predicted threat emitted for evaluation."""

    threat_key: str = Field(min_length=1)
    target: str = Field(min_length=1)
    weakness_class: str = Field(min_length=1)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    reviewed_status: Literal["accepted", "edited", "rejected", "pending"] | None = None


class PredictedVCTriage(BaseModel):
    """Predicted Vulnerability Context tier, mapping, and grouping for a finding."""

    finding_id: str = Field(min_length=1)
    tier: Literal["act_now", "fix_soon", "track", "deprioritized"]
    mapped_element_key: str | None = None
    group_id: str | None = None


class PredictedRunTelemetry(BaseModel):
    """Execution telemetry used for cost, cache, incremental, and timing metrics."""

    wall_seconds: float = 0.0
    tokens_total: int = 0
    cost_usd: float = 0.0
    loc_count: int = 1000
    cache_hits: int = 0
    llm_calls_total: int = 0
    incremental_tokens: int | None = None
    full_tokens: int | None = None
    graph_only_threat_recall: float | None = None


class PredictedOutput(BaseModel):
    """Normalized evaluation prediction payload for a single benchmark run."""

    app: str = Field(min_length=1)
    run_seed: int = 1
    entry_points: list[str] = Field(default_factory=list)
    facts: list[PredictedFact] = Field(default_factory=list)
    threats: list[PredictedThreat] = Field(default_factory=list)
    repeat_run_threat_keys: list[list[str]] = Field(default_factory=list)
    vc_triage: list[PredictedVCTriage] = Field(default_factory=list)
    telemetry: PredictedRunTelemetry = Field(default_factory=PredictedRunTelemetry)
    supplied_evidence_ids: set[str] = Field(default_factory=set)


class EvaluationMetrics(BaseModel):
    """Computed metrics dictionary plus structured diagnostic details."""

    values: dict[str, float | None]
    details: dict[str, Any] = Field(default_factory=dict)


class EvalRunResult(BaseModel):
    """Persisted result of a complete evaluation run written to metrics.json."""

    run_id: str
    benchmark: str
    stack_mode: str = "adapter"
    timestamp: str
    metrics: dict[str, float | None]
    violations: list[ThresholdViolation] = Field(default_factory=list)
    passed: bool
