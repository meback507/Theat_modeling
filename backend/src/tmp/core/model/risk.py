"""Deterministic risk scoring, matrix settings, human overrides, and 360 coverage (FR-T-6, FR-T-10).

Requirements: FR-T-6, FR-T-7, FR-T-10, FR-A-3.
"""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.config import AppSettings
from tmp.core.common.db import require_tenant_id, tenant_session
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError, ValidationError
from tmp.core.model.completeness import _evidence_signature, _resolve_targets
from tmp.core.model.enums import FactStatus, Layer, Severity
from tmp.core.model.orm import (
    AuditLogORM,
    ControlAppliedORM,
    EvidenceORM,
    FactORM,
    ModelVersionORM,
    NodeORM,
    SettingORM,
    ThreatORM,
)
from tmp.core.model.provenance import EvidenceInput, EvidenceKind

RiskMethod = Literal["qualitative_matrix", "dread", "cvss_like"]
CoverageLayerStatus = Literal["assessed", "partial", "not_assessed"]

_VALID_SEVERITIES = {s.value: s for s in Severity}
_SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)

DEFAULT_RISK_SETTINGS_KEY = "risk"


class RiskSettingsConfig(BaseModel):
    """Tenant-configurable risk scoring method and matrix thresholds (FR-T-6)."""

    method: RiskMethod = "qualitative_matrix"
    critical_min: float = Field(default=20.0, ge=1.0, le=25.0)
    high_min: float = Field(default=12.0, ge=1.0, le=25.0)
    medium_min: float = Field(default=6.0, ge=1.0, le=25.0)
    low_min: float = Field(default=3.0, ge=1.0, le=25.0)
    override_matrix: dict[str, Severity] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_thresholds(self) -> RiskSettingsConfig:
        if not (self.low_min <= self.medium_min <= self.high_min <= self.critical_min):
            raise ValueError(
                "Thresholds must satisfy low_min <= medium_min <= high_min <= critical_min"
            )
        return self


class ComputedRiskScore(BaseModel):
    """Deterministic output of the risk calculation engine."""

    risk_score: float
    risk_level: Severity
    likelihood: int
    impact: int
    method: RiskMethod


class RiskOverrideInput(BaseModel):
    """Human risk override request requiring an explicit written reason (FR-T-6)."""

    likelihood: int | None = Field(default=None, ge=1, le=5)
    impact: int | None = Field(default=None, ge=1, le=5)
    factors: dict[str, Any] = Field(default_factory=dict)
    reason: str = ""


class RiskOverrideOutcome(BaseModel):
    """Persisted risk override details returned by RiskService."""

    threat_id: uuid.UUID
    risk_score: float
    risk_level: Severity
    residual_risk: Severity
    risk_override: dict[str, Any]


class CoverageFactInput(BaseModel):
    """Minimal fact summary needed for 360 layer coverage computation."""

    id: uuid.UUID
    layer: Layer | None
    status: FactStatus


class CoverageEvidenceInput(BaseModel):
    """Minimal evidence link tied to an architecture layer."""

    owner_id: uuid.UUID
    layer: Layer | None
    item: EvidenceInput


class CoverageThreatInput(BaseModel):
    """Minimal threat summary tied to an architecture layer."""

    layer: Layer
    risk_level: Severity | None = None
    verified: bool = False


class Coverage360LayerDTO(BaseModel):
    """Single row of the 9-layer 360 coverage matrix (FR-T-10)."""

    layer: Layer
    status: CoverageLayerStatus
    hatched: bool
    score: float
    target: int
    evidence_count: int
    fact_count: int
    unknown_fact_count: int
    threat_count: int
    verified_threat_count: int
    high_critical_count: int


class Coverage360MatrixDTO(BaseModel):
    """Full 9-layer 360 coverage matrix per model version (FR-T-10)."""

    version_id: uuid.UUID | None = None
    layers_assessed: int
    layers_partial: int
    layers_not_assessed: int
    total_evidence: int
    total_threats: int
    not_assessed_layers: list[Layer] = Field(default_factory=list)
    layers: list[Coverage360LayerDTO] = Field(default_factory=list)


def _clamp_1_5(val: Any, *, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValidationError(f"Risk factor '{field_name}' must be an integer between 1 and 5")
    int_val = round(float(val))
    if int_val < 1 or int_val > 5:
        raise ValidationError(f"Risk factor '{field_name}' must be between 1 and 5")
    return int_val


def _map_qualitative_level(score: float, settings: RiskSettingsConfig) -> Severity:
    if score >= settings.critical_min:
        return Severity.CRITICAL
    if score >= settings.high_min:
        return Severity.HIGH
    if score >= settings.medium_min:
        return Severity.MEDIUM
    if score >= settings.low_min:
        return Severity.LOW
    return Severity.INFO


def _map_10_scale_level(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


def compute_deterministic_risk_score(
    *,
    settings: RiskSettingsConfig,
    likelihood: int,
    impact: int,
    factors: dict[str, Any] | None = None,
) -> ComputedRiskScore:
    """Compute exact repeatable numeric score and severity from validated factors (FR-T-6)."""
    l_val = _clamp_1_5(likelihood, field_name="likelihood")
    i_val = _clamp_1_5(impact, field_name="impact")
    fac = dict(factors or {})

    if settings.method == "qualitative_matrix":
        score = round(float(l_val * i_val), 2)
        cell_key = f"{l_val}_{i_val}"
        level = settings.override_matrix.get(cell_key) or _map_qualitative_level(score, settings)
        return ComputedRiskScore(
            risk_score=score,
            risk_level=level,
            likelihood=l_val,
            impact=i_val,
            method="qualitative_matrix",
        )

    if settings.method == "dread":
        d = _clamp_1_5(fac.get("damage", i_val), field_name="damage")
        r = _clamp_1_5(fac.get("reproducibility", l_val), field_name="reproducibility")
        e = _clamp_1_5(fac.get("exploitability", l_val), field_name="exploitability")
        a = _clamp_1_5(fac.get("affected_users", i_val), field_name="affected_users")
        disc = _clamp_1_5(fac.get("discoverability", l_val), field_name="discoverability")
        score = round(((d + r + e + a + disc) / 5.0) * 2.0, 2)
        return ComputedRiskScore(
            risk_score=score,
            risk_level=_map_10_scale_level(score),
            likelihood=l_val,
            impact=i_val,
            method="dread",
        )

    # cvss_like
    exp_map = {"internet": 1.0, "public": 1.0, "vpc": 0.65, "internal": 0.45, "local": 0.35}
    auth_map = {"none": 1.0, "single_factor": 0.8, "mfa": 0.45, "mtls": 0.4}
    skill_map = {"low": 1.0, "medium": 0.75, "high": 0.45}
    w_exp = exp_map.get(str(fac.get("exposure", "")).lower(), 0.75)
    w_auth = auth_map.get(str(fac.get("authn_required", "")).lower(), 0.8)
    w_skill = skill_map.get(str(fac.get("skill_required", "")).lower(), 0.8)
    base_exploit = (l_val / 5.0) * (0.45 * w_exp + 0.35 * w_auth + 0.20 * w_skill)
    base_impact = i_val / 5.0
    raw_10 = min(10.0, round(10.0 * (0.55 * base_impact + 0.45 * base_exploit), 2))
    return ComputedRiskScore(
        risk_score=raw_10,
        risk_level=_map_10_scale_level(raw_10),
        likelihood=l_val,
        impact=i_val,
        method="cvss_like",
    )


def severity_step_down(level: Severity, steps: int) -> Severity:
    """Lower severity level deterministically by `steps` (floored at LOW unless INFO)."""
    if level == Severity.INFO or steps <= 0:
        return level
    idx = _SEVERITY_ORDER.index(level)
    new_idx = max(1, idx - steps)
    return _SEVERITY_ORDER[new_idx]


def compute_residual_risk_from_statuses(
    inherent_level: Severity,
    control_statuses: Sequence[str | None],
) -> Severity:
    """Compute residual risk solely from verified `present` controls (FR-T-7)."""
    if not control_statuses:
        return inherent_level
    present = sum(1 for s in control_statuses if s == "present")
    if present == 0:
        return inherent_level
    if present >= len(control_statuses):
        return severity_step_down(inherent_level, 2)
    return severity_step_down(inherent_level, 1)


def build_risk_override_record(
    *,
    override: RiskOverrideInput,
    settings: RiskSettingsConfig,
    actor_user_id: uuid.UUID,
    current_likelihood: int = 3,
    current_impact: int = 3,
    now: dt.datetime | None = None,
) -> tuple[dict[str, Any], ComputedRiskScore]:
    """Validate reason requirement and compute deterministic overridden score (FR-T-6)."""
    clean_reason = override.reason.strip()
    if not clean_reason:
        raise ValidationError("Risk override requires a non-empty reason")

    l_val = override.likelihood if override.likelihood is not None else current_likelihood
    i_val = override.impact if override.impact is not None else current_impact
    scored = compute_deterministic_risk_score(
        settings=settings,
        likelihood=l_val,
        impact=i_val,
        factors=override.factors,
    )
    stamp = (now or dt.datetime.now(dt.UTC)).isoformat()
    record: dict[str, Any] = {
        "likelihood": scored.likelihood,
        "impact": scored.impact,
        "factors": dict(override.factors),
        "method": scored.method,
        "risk_score": scored.risk_score,
        "risk_level": scored.risk_level.value,
        "reason": clean_reason,
        "overridden_by": str(actor_user_id),
        "overridden_at": stamp,
    }
    return record, scored


def build_coverage_360(
    *,
    facts: Sequence[CoverageFactInput],
    evidence: Sequence[CoverageEvidenceInput],
    threats: Sequence[CoverageThreatInput],
    version_id: uuid.UUID | None = None,
    target_per_layer: dict[Layer, int] | None = None,
) -> Coverage360MatrixDTO:
    """Compute 9-layer 360 coverage from evidence & threats, flagging zero evidence not_assessed."""
    targets = _resolve_targets(target_per_layer)
    fact_counts: dict[Layer, int] = {layer: 0 for layer in Layer}
    unknown_counts: dict[Layer, int] = {layer: 0 for layer in Layer}
    for fact in facts:
        if fact.layer is not None:
            fact_counts[fact.layer] += 1
            if fact.status == FactStatus.UNKNOWN:
                unknown_counts[fact.layer] += 1

    ev_counts: dict[Layer, int] = {layer: 0 for layer in Layer}
    seen_sigs: set[str] = set()
    for ev in evidence:
        if ev.layer is None:
            continue
        sig = _evidence_signature(ev.owner_id, ev.item)
        if sig in seen_sigs:
            continue
        seen_sigs.add(sig)
        ev_counts[ev.layer] += 1

    threat_counts: dict[Layer, int] = {layer: 0 for layer in Layer}
    verified_counts: dict[Layer, int] = {layer: 0 for layer in Layer}
    hc_counts: dict[Layer, int] = {layer: 0 for layer in Layer}
    for th in threats:
        threat_counts[th.layer] += 1
        if th.verified:
            verified_counts[th.layer] += 1
        if th.risk_level in {Severity.HIGH, Severity.CRITICAL}:
            hc_counts[th.layer] += 1

    rows: list[Coverage360LayerDTO] = []
    assessed = 0
    partial = 0
    not_assessed_list: list[Layer] = []
    for layer in Layer:
        ev_cnt = ev_counts[layer]
        target = targets[layer]
        if ev_cnt == 0:
            status: CoverageLayerStatus = "not_assessed"
            hatched = True
            score = 0.0
            not_assessed_list.append(layer)
        elif ev_cnt < target:
            status = "partial"
            hatched = False
            score = round(min(1.0, ev_cnt / target), 4)
            partial += 1
        else:
            status = "assessed"
            hatched = False
            score = 1.0
            assessed += 1

        rows.append(
            Coverage360LayerDTO(
                layer=layer,
                status=status,
                hatched=hatched,
                score=score,
                target=target,
                evidence_count=ev_cnt,
                fact_count=fact_counts[layer],
                unknown_fact_count=unknown_counts[layer],
                threat_count=threat_counts[layer],
                verified_threat_count=verified_counts[layer],
                high_critical_count=hc_counts[layer],
            )
        )

    return Coverage360MatrixDTO(
        version_id=version_id,
        layers_assessed=assessed,
        layers_partial=partial,
        layers_not_assessed=len(not_assessed_list),
        total_evidence=len(seen_sigs),
        total_threats=len(threats),
        not_assessed_layers=not_assessed_list,
        layers=rows,
    )


def compute_version_coverage_360_in_session(
    *,
    session: Session,
    version_id: uuid.UUID,
) -> Coverage360MatrixDTO:
    """Compute live 360 layer coverage matrix from DB facts, evidence, and threats."""
    fact_rows = list(session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all())
    node_rows = list(session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all())
    threat_rows = list(
        session.scalars(select(ThreatORM).where(ThreatORM.version_id == version_id)).all()
    )

    layer_by_owner: dict[tuple[str, uuid.UUID], Layer] = {}
    for f in fact_rows:
        if f.layer is not None:
            layer_by_owner[("fact", f.id)] = f.layer
    for n in node_rows:
        if n.layer is not None:
            layer_by_owner[("node", n.id)] = n.layer
    for t in threat_rows:
        layer_by_owner[("threat", t.id)] = t.layer

    owner_ids = [oid for _, oid in layer_by_owner]
    ev_inputs: list[CoverageEvidenceInput] = []
    if owner_ids:
        for ev in session.scalars(
            select(EvidenceORM).where(EvidenceORM.owner_id.in_(owner_ids))
        ).all():
            layer = layer_by_owner.get((ev.owner_kind, ev.owner_id))
            if layer is None:
                continue
            kind: EvidenceKind = ev.kind  # type: ignore[assignment]
            ev_inputs.append(
                CoverageEvidenceInput(
                    owner_id=ev.owner_id,
                    layer=layer,
                    item=EvidenceInput(
                        kind=kind,
                        ref=ev.ref,
                        range=ev.range,
                        input_id=ev.input_id,
                        content_hash=ev.content_hash,
                        excerpt_redacted=ev.excerpt_redacted,
                    ),
                )
            )

    fact_inputs = [CoverageFactInput(id=f.id, layer=f.layer, status=f.status) for f in fact_rows]
    threat_inputs = [
        CoverageThreatInput(
            layer=t.layer,
            risk_level=t.risk_level,
            verified=t.verification.value == "verified",
        )
        for t in threat_rows
    ]
    return build_coverage_360(
        facts=fact_inputs,
        evidence=ev_inputs,
        threats=threat_inputs,
        version_id=version_id,
    )


def load_risk_settings_in_session(
    session: Session,
    tenant_id: uuid.UUID,
) -> RiskSettingsConfig:
    """Load tenant risk settings from `settings` table with qualitative matrix fallback."""
    row = session.scalar(
        select(SettingORM).where(
            SettingORM.tenant_id == tenant_id,
            SettingORM.key == DEFAULT_RISK_SETTINGS_KEY,
        )
    )
    if row is None or not isinstance(row.value, dict):
        return RiskSettingsConfig()
    return RiskSettingsConfig.model_validate(row.value)


class RiskService:
    """Application service managing risk settings, human overrides, and 360 coverage."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None,
        settings: AppSettings,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings

    def _require_factory(self) -> sessionmaker[Session]:
        if self._session_factory is None:
            raise ServiceUnavailableError("Database session factory is not configured")
        return self._session_factory

    def get_risk_settings(self, *, tenant_id: uuid.UUID) -> RiskSettingsConfig:
        """Read tenant risk matrix configuration."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            return load_risk_settings_in_session(session, tenant_id)

    def update_risk_settings(
        self,
        *,
        tenant_id: uuid.UUID,
        config: RiskSettingsConfig,
        actor_user_id: uuid.UUID,
    ) -> RiskSettingsConfig:
        """Upsert tenant risk scoring method & matrix thresholds."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            payload = config.model_dump(mode="json")
            existing = session.scalar(
                select(SettingORM).where(
                    SettingORM.tenant_id == tenant_id,
                    SettingORM.key == DEFAULT_RISK_SETTINGS_KEY,
                )
            )
            if existing is None:
                session.add(
                    SettingORM(tenant_id=tenant_id, key=DEFAULT_RISK_SETTINGS_KEY, value=payload)
                )
            else:
                existing.value = payload

            session.add(
                AuditLogORM(
                    tenant_id=tenant_id,
                    actor=actor_user_id,
                    action="settings.risk.updated",
                    target_kind="settings",
                    target_id=tenant_id,
                    summary={"method": config.method, "critical_min": config.critical_min},
                )
            )
            session.commit()
            return RiskSettingsConfig.model_validate(payload)

    def override_threat_risk(
        self,
        *,
        tenant_id: uuid.UUID,
        threat_id: uuid.UUID,
        actor_user_id: uuid.UUID,
        override: RiskOverrideInput,
    ) -> RiskOverrideOutcome:
        """Record a human risk factor/score override requiring a non-empty reason (FR-T-6)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            threat = session.scalar(
                select(ThreatORM).where(ThreatORM.id == threat_id).with_for_update()
            )
            if threat is None:
                raise NotFoundError(f"Threat {threat_id} was not found")

            cfg = load_risk_settings_in_session(session, tid)
            record, scored = build_risk_override_record(
                override=override,
                settings=cfg,
                actor_user_id=actor_user_id,
                current_likelihood=threat.likelihood or 3,
                current_impact=threat.impact or 3,
            )

            controls = list(
                session.scalars(
                    select(ControlAppliedORM).where(ControlAppliedORM.threat_id == threat.id)
                ).all()
            )
            residual = compute_residual_risk_from_statuses(
                scored.risk_level, [c.status for c in controls]
            )

            threat.likelihood = scored.likelihood
            threat.impact = scored.impact
            threat.risk_score = scored.risk_score
            threat.risk_level = scored.risk_level
            threat.residual_risk = residual
            threat.risk_factors = {**dict(threat.risk_factors or {}), **dict(override.factors)}
            threat.risk_override = record

            session.add(
                AuditLogORM(
                    tenant_id=tid,
                    actor=actor_user_id,
                    action="threat.risk_overridden",
                    target_kind="threat",
                    target_id=threat.id,
                    summary={
                        "risk_score": scored.risk_score,
                        "risk_level": scored.risk_level.value,
                        "reason": record["reason"],
                    },
                )
            )
            session.commit()
            return RiskOverrideOutcome(
                threat_id=threat.id,
                risk_score=scored.risk_score,
                risk_level=scored.risk_level,
                residual_risk=residual,
                risk_override=record,
            )

    def get_version_coverage_360(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
    ) -> Coverage360MatrixDTO:
        """Return 9-layer 360 coverage matrix for a model version (FR-T-10)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == version_id)
            )
            if version is None:
                raise NotFoundError(f"Model version {version_id} was not found")
            return compute_version_coverage_360_in_session(session=session, version_id=version.id)
