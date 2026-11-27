"""Canonical Environment Profile domain models, assembler, and gap-question sync.

Requirements: FR-E-1, FR-E-2, FR-E-3, FR-P-6, FR-M-1, FR-M-2.
"""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.common.db import require_tenant_id
from tmp.core.common.exceptions import NotFoundError
from tmp.core.common.ids import uuid7
from tmp.core.model.entities import Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import (
    ConfidenceBand,
    FactStatus,
    Layer,
    SourceType,
    confidence_band_for,
)
from tmp.core.model.keys import normalize_node_type
from tmp.core.model.orm import (
    EvidenceORM,
    FactORM,
    GapQuestionORM,
    ModelVersionORM,
    NodeORM,
)
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.core.model.service import ModelService


@dataclass(frozen=True)
class EnvironmentFieldSpec:
    """Definition of one FR-E-1 environment profile field and its gap question template."""

    field_key: str
    label: str
    fact_key: str
    fallback_fact_keys: tuple[str, ...]
    subject_stable_key: str
    subject_kind: str
    answer_type: str
    choices: tuple[str, ...]
    question_text: str
    layer: Layer


ENVIRONMENT_PROFILE_FIELDS: tuple[EnvironmentFieldSpec, ...] = (
    EnvironmentFieldSpec(
        field_key="hosting_platform",
        label="Hosting platform",
        fact_key="deploy.hosting",
        fallback_fact_keys=(),
        subject_stable_key="env_item:runtime",
        subject_kind="node",
        answer_type="choice",
        choices=("k8s", "vm", "serverless", "paas", "on_prem"),
        question_text="What hosting platform runs this application in production?",
        layer=Layer.DEPLOYMENT_ENV,
    ),
    EnvironmentFieldSpec(
        field_key="network_exposure",
        label="Network exposure",
        fact_key="deploy.exposure",
        fallback_fact_keys=(),
        subject_stable_key="env_item:runtime",
        subject_kind="node",
        answer_type="choice",
        choices=("internet", "partner", "internal", "local"),
        question_text="Who can reach this application over the network?",
        layer=Layer.DEPLOYMENT_ENV,
    ),
    EnvironmentFieldSpec(
        field_key="ingress_path",
        label="Ingress path",
        fact_key="deploy.ingress_path",
        fallback_fact_keys=(),
        subject_stable_key="env_item:runtime",
        subject_kind="node",
        answer_type="text",
        choices=(),
        question_text=(
            "How does incoming traffic enter the application "
            "(for example ALB, NGINX ingress, API gateway, or direct)?"
        ),
        layer=Layer.DEPLOYMENT_ENV,
    ),
    EnvironmentFieldSpec(
        field_key="runtime_identity_permissions",
        label="Runtime identity and permissions",
        fact_key="deploy.runtime_identity_privileges",
        fallback_fact_keys=("deploy.runs_as_root",),
        subject_stable_key="component:application",
        subject_kind="node",
        answer_type="text",
        choices=(),
        question_text="What runtime identity and permissions does the application run with?",
        layer=Layer.DEPLOYMENT_ENV,
    ),
    EnvironmentFieldSpec(
        field_key="secrets_store",
        label="Secrets store",
        fact_key="secrets.store",
        fallback_fact_keys=(),
        subject_stable_key="env_item:runtime",
        subject_kind="node",
        answer_type="choice",
        choices=("vault", "kms", "env", "file", "none"),
        question_text="Where are production secrets stored and injected?",
        layer=Layer.DEPLOYMENT_ENV,
    ),
    EnvironmentFieldSpec(
        field_key="configuration_management",
        label="Configuration management",
        fact_key="deploy.config_management",
        fallback_fact_keys=(),
        subject_stable_key="env_item:runtime",
        subject_kind="node",
        answer_type="text",
        choices=(),
        question_text=(
            "How is environment configuration and infrastructure managed "
            "(for example Terraform, Helm, GitOps, CloudFormation, or manual)?"
        ),
        layer=Layer.DEPLOYMENT_ENV,
    ),
    EnvironmentFieldSpec(
        field_key="cicd_path_to_production",
        label="CI/CD path to production",
        fact_key="build.pipeline_protected",
        fallback_fact_keys=(),
        subject_stable_key="env_item:pipeline",
        subject_kind="node",
        answer_type="boolean",
        choices=(),
        question_text=(
            "Is the CI/CD path to production protected with pinned steps, "
            "approvals, and artifact integrity checks?"
        ),
        layer=Layer.SUPPLY_CHAIN,
    ),
    EnvironmentFieldSpec(
        field_key="logging_and_monitoring",
        label="Logging and monitoring",
        fact_key="ops.monitoring.alerting",
        fallback_fact_keys=("ops.logging.audit_events",),
        subject_stable_key="env_item:runtime",
        subject_kind="node",
        answer_type="boolean",
        choices=(),
        question_text="Is centralized security logging and alerting enabled for this environment?",
        layer=Layer.OPERATIONS,
    ),
    EnvironmentFieldSpec(
        field_key="backup_and_recovery",
        label="Backup and recovery",
        fact_key="ops.backup.tested",
        fallback_fact_keys=(),
        subject_stable_key="env_item:runtime",
        subject_kind="node",
        answer_type="boolean",
        choices=(),
        question_text="Are backups configured and recovery procedures periodically tested?",
        layer=Layer.OPERATIONS,
    ),
)

_FIELD_BY_FACT_KEY: dict[str, EnvironmentFieldSpec] = {
    spec.fact_key: spec for spec in ENVIRONMENT_PROFILE_FIELDS
}


class GapQuestionSnapshot(BaseModel):
    """Lightweight gap question snapshot for pure profile assembly."""

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    project_id: uuid.UUID
    version_id: uuid.UUID | None
    question_text: str
    answer_type: str
    choices: list[Any]
    maps_to_fact_key: str
    subject_kind: str
    subject_id: uuid.UUID | None
    status: str
    answer_value: Any | None
    fact_id: uuid.UUID | None
    created_at: dt.datetime
    answered_at: dt.datetime | None


class EnvironmentFieldDTO(BaseModel):
    """Resolved or missing FR-E-1 environment field with full provenance."""

    field_key: str
    label: str
    fact_key: str
    status: str
    value: Any | None = None
    source_type: SourceType | None = None
    extractor: str | None = None
    confidence: float | None = None
    band: ConfidenceBand | None = None
    subject_stable_key: str | None = None
    evidence: list[EvidenceInput] = Field(default_factory=list)
    searched: list[str] | None = None
    open_question_id: uuid.UUID | None = None


class EnvironmentItemSummaryDTO(BaseModel):
    """Summary of one `env_item` canonical node in the version."""

    node_id: uuid.UUID
    stable_key: str
    name: str
    attrs: dict[str, Any] = Field(default_factory=dict)
    fact_keys: list[str] = Field(default_factory=list)


class EnvironmentProfileDTO(BaseModel):
    """Assembled standalone application Environment Profile for a model version (FR-E-1..3)."""

    project_id: uuid.UUID
    version_id: uuid.UUID
    standalone: bool = True
    populated_fields: int
    total_fields: int
    missing_fields: list[str] = Field(default_factory=list)
    fields: list[EnvironmentFieldDTO] = Field(default_factory=list)
    env_items: list[EnvironmentItemSummaryDTO] = Field(default_factory=list)
    open_questions: list[GapQuestionSnapshot] = Field(default_factory=list)


def _is_unknown_fact(fact: Fact) -> bool:
    if fact.provenance.status == FactStatus.UNKNOWN:
        return True
    if isinstance(fact.value, dict) and fact.value.get("unknown") is True:
        return True
    return False


def _select_best_fact(
    spec: EnvironmentFieldSpec,
    facts: Sequence[Fact],
) -> Fact | None:
    keys_order = (spec.fact_key, *spec.fallback_fact_keys)
    candidates = [
        fact
        for fact in facts
        if fact.key in keys_order and fact.provenance.status != FactStatus.REJECTED
    ]
    if not candidates:
        return None

    def _rank(fact: Fact) -> tuple[int, int, int, int, float]:
        resolved = 1 if not _is_unknown_fact(fact) else 0
        is_human = 1 if fact.provenance.source.type == SourceType.HUMAN else 0
        is_confirmed = 1 if fact.provenance.status == FactStatus.CONFIRMED else 0
        exact_key = 1 if fact.key == spec.fact_key else 0
        return (resolved, is_human, is_confirmed, exact_key, float(fact.provenance.confidence))

    return max(candidates, key=_rank)


def assemble_environment_profile(
    *,
    project_id: uuid.UUID,
    version_id: uuid.UUID,
    nodes: Sequence[Node],
    facts: Sequence[Fact],
    questions: Sequence[GapQuestionSnapshot],
) -> EnvironmentProfileDTO:
    """Assemble the 9-field standalone Environment Profile deterministically (FR-E-1..FR-E-3)."""
    node_by_id: dict[uuid.UUID, Node] = {n.id: n for n in nodes}
    open_q_by_fact_key: dict[str, GapQuestionSnapshot] = {}
    open_questions: list[GapQuestionSnapshot] = []
    for q in questions:
        if q.status == "open":
            open_questions.append(q)
            if q.maps_to_fact_key not in open_q_by_fact_key:
                open_q_by_fact_key[q.maps_to_fact_key] = q

    fields_out: list[EnvironmentFieldDTO] = []
    missing_fields: list[str] = []
    populated_count = 0

    for spec in ENVIRONMENT_PROFILE_FIELDS:
        chosen = _select_best_fact(spec, facts)
        open_q = open_q_by_fact_key.get(spec.fact_key)

        if chosen is None:
            missing_fields.append(spec.field_key)
            fields_out.append(
                EnvironmentFieldDTO(
                    field_key=spec.field_key,
                    label=spec.label,
                    fact_key=spec.fact_key,
                    status="missing",
                    open_question_id=open_q.id if open_q is not None else None,
                )
            )
            continue

        subj_node = node_by_id.get(chosen.subject_id) if chosen.subject_kind == "node" else None
        subj_key = subj_node.stable_key if subj_node is not None else spec.subject_stable_key
        is_unk = _is_unknown_fact(chosen)
        if is_unk:
            missing_fields.append(spec.field_key)
            status_str = "unknown"
        else:
            populated_count += 1
            status_str = chosen.provenance.status.value

        fields_out.append(
            EnvironmentFieldDTO(
                field_key=spec.field_key,
                label=spec.label,
                fact_key=chosen.key,
                status=status_str,
                value=None if is_unk else chosen.value,
                source_type=chosen.provenance.source.type,
                extractor=chosen.provenance.source.extractor,
                confidence=float(chosen.provenance.confidence),
                band=confidence_band_for(float(chosen.provenance.confidence)),
                subject_stable_key=subj_key,
                evidence=list(chosen.provenance.evidence),
                searched=list(chosen.provenance.searched)
                if chosen.provenance.searched is not None
                else None,
                open_question_id=open_q.id if open_q is not None else None,
            )
        )

    env_items: list[EnvironmentItemSummaryDTO] = []
    facts_by_node: dict[uuid.UUID, list[str]] = {}
    for fact in facts:
        if fact.subject_kind == "node":
            facts_by_node.setdefault(fact.subject_id, []).append(fact.key)

    for node in sorted(nodes, key=lambda n: n.stable_key):
        if normalize_node_type(node.type) == "env_item":
            env_items.append(
                EnvironmentItemSummaryDTO(
                    node_id=node.id,
                    stable_key=node.stable_key,
                    name=node.name,
                    attrs=dict(node.attrs),
                    fact_keys=sorted(set(facts_by_node.get(node.id, ()))),
                )
            )

    return EnvironmentProfileDTO(
        project_id=project_id,
        version_id=version_id,
        standalone=True,
        populated_fields=populated_count,
        total_fields=len(ENVIRONMENT_PROFILE_FIELDS),
        missing_fields=missing_fields,
        fields=fields_out,
        env_items=env_items,
        open_questions=open_questions,
    )


def _orm_evidence_by_fact(
    session: Session,
    fact_ids: list[uuid.UUID],
) -> dict[uuid.UUID, list[EvidenceInput]]:
    ev_by_fact: dict[uuid.UUID, list[EvidenceInput]] = {}
    if not fact_ids:
        return ev_by_fact
    rows = session.scalars(
        select(EvidenceORM).where(
            EvidenceORM.owner_kind == "fact",
            EvidenceORM.owner_id.in_(fact_ids),
        )
    ).all()
    for row in rows:
        kind_lit: EvidenceKind = row.kind  # type: ignore[assignment]
        ev_by_fact.setdefault(row.owner_id, []).append(
            EvidenceInput(
                kind=kind_lit,
                ref=row.ref,
                range=row.range,
                input_id=row.input_id,
                content_hash=row.content_hash,
                excerpt_redacted=row.excerpt_redacted,
            )
        )
    return ev_by_fact


def _to_domain_facts(session: Session, fact_orms: Sequence[FactORM]) -> list[Fact]:
    ev_map = _orm_evidence_by_fact(session, [f.id for f in fact_orms])
    return [
        Fact(
            id=row.id,
            version_id=row.version_id,
            subject_kind=row.subject_kind,  # type: ignore[arg-type]
            subject_id=row.subject_id,
            key=row.key,
            value=row.value,
            layer=row.layer,
            locked=row.locked,
            provenance=ProvenanceEnvelope(
                source=ProvenanceSource(
                    type=row.source_type,
                    extractor=row.extractor,
                    extractor_version=row.extractor_version,
                ),
                evidence=ev_map.get(row.id, []),
                confidence=float(row.confidence),
                status=row.status,
                searched=row.searched,
                first_seen_version=row.first_seen_version,
                last_seen_version=row.last_seen_version,
            ),
        )
        for row in fact_orms
    ]


def load_environment_profile_for_version(
    *,
    session: Session,
    version_id: uuid.UUID,
) -> EnvironmentProfileDTO:
    """Load canonical model rows + gap questions and assemble EnvironmentProfileDTO."""
    version = session.scalar(select(ModelVersionORM).where(ModelVersionORM.id == version_id))
    if version is None:
        raise NotFoundError(f"Model version {version_id} was not found")

    node_orms = list(session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all())
    fact_orms = list(session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all())
    q_orms = list(
        session.scalars(
            select(GapQuestionORM)
            .where(GapQuestionORM.project_id == version.project_id)
            .order_by(GapQuestionORM.created_at.asc())
        ).all()
    )

    domain_nodes = [
        Node(
            id=n.id,
            version_id=n.version_id,
            stable_key=n.stable_key,
            type=n.type,
            name=n.name,
            parent_node_id=n.parent_node_id,
            attrs=dict(n.attrs),
            content_hash=n.content_hash,
            layer=n.layer,
        )
        for n in node_orms
    ]
    domain_facts = _to_domain_facts(session, fact_orms)
    q_snaps = [
        GapQuestionSnapshot(
            id=q.id,
            project_id=q.project_id,
            version_id=q.version_id,
            question_text=q.question_text,
            answer_type=q.answer_type,
            choices=list(q.choices),
            maps_to_fact_key=q.maps_to_fact_key,
            subject_kind=q.subject_kind,
            subject_id=q.subject_id,
            status=q.status,
            answer_value=q.answer_value,
            fact_id=q.fact_id,
            created_at=q.created_at,
            answered_at=q.answered_at,
        )
        for q in q_orms
    ]
    return assemble_environment_profile(
        project_id=version.project_id,
        version_id=version.id,
        nodes=domain_nodes,
        facts=domain_facts,
        questions=q_snaps,
    )


def sync_environment_gap_questions(
    *,
    session: Session,
    project_id: uuid.UUID,
    version_id: uuid.UUID,
    node_ids_by_stable_key: dict[str, uuid.UUID],
) -> tuple[int, EnvironmentProfileDTO]:
    """Carry answered env questions forward and create open questions for missing FR-E-1 fields."""
    tid = require_tenant_id(session)
    model_svc = ModelService(session)

    existing_qs = list(
        session.scalars(select(GapQuestionORM).where(GapQuestionORM.project_id == project_id)).all()
    )
    open_by_key: dict[str, GapQuestionORM] = {}
    answered_by_key: dict[str, GapQuestionORM] = {}
    for q in existing_qs:
        if q.maps_to_fact_key not in _FIELD_BY_FACT_KEY:
            continue
        if q.status == "open" and q.maps_to_fact_key not in open_by_key:
            open_by_key[q.maps_to_fact_key] = q
        elif q.status == "answered":
            answered_by_key[q.maps_to_fact_key] = q

    # Preserve previously human-answered environment questions on new draft versions
    for fact_key, ans_q in answered_by_key.items():
        if ans_q.answer_value is None:
            continue
        spec = _FIELD_BY_FACT_KEY[fact_key]
        target_node_id = node_ids_by_stable_key.get(
            spec.subject_stable_key,
            node_ids_by_stable_key.get("component:application"),
        )
        subj_kind = "node" if target_node_id is not None else "project"
        subj_id = target_node_id or project_id
        searched = [f"question:{ans_q.id}"] if ans_q.answer_value is False else None
        model_svc.upsert_fact(
            version_id=version_id,
            subject_kind=subj_kind,
            subject_id=subj_id,
            key=spec.fact_key,
            value=ans_q.answer_value,
            source_type=SourceType.HUMAN,
            confidence=1.0,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="answer", ref=f"question:{ans_q.id}")],
            searched=searched,
            layer=spec.layer,
            extractor="gap_questionnaire",
            extractor_version="v1",
            lock=True,
        )

    profile = load_environment_profile_for_version(session=session, version_id=version_id)
    created_count = 0
    for field in profile.fields:
        resolved_spec: EnvironmentFieldSpec | None = _FIELD_BY_FACT_KEY.get(field.fact_key)
        if resolved_spec is None:
            resolved_spec = next(
                (item for item in ENVIRONMENT_PROFILE_FIELDS if item.field_key == field.field_key),
                None,
            )
        if resolved_spec is None:
            continue

        is_missing = field.status in {"missing", "unknown"}
        existing_open = open_by_key.get(resolved_spec.fact_key)
        target_node_id = node_ids_by_stable_key.get(
            resolved_spec.subject_stable_key,
            node_ids_by_stable_key.get("component:application"),
        )
        subj_kind = "node" if target_node_id is not None else "project"
        subj_id = target_node_id or project_id

        if is_missing:
            if resolved_spec.fact_key in answered_by_key:
                continue
            if existing_open is not None:
                existing_open.version_id = version_id
                existing_open.subject_kind = subj_kind
                existing_open.subject_id = subj_id
            else:
                session.add(
                    GapQuestionORM(
                        id=uuid7(),
                        tenant_id=tid,
                        project_id=project_id,
                        version_id=version_id,
                        question_text=resolved_spec.question_text,
                        answer_type=resolved_spec.answer_type,
                        choices=list(resolved_spec.choices),
                        maps_to_fact_key=resolved_spec.fact_key,
                        subject_kind=subj_kind,
                        subject_id=subj_id,
                        status="open",
                    )
                )
                created_count += 1
        elif existing_open is not None:
            existing_open.status = "dismissed"

    session.flush()
    refreshed = load_environment_profile_for_version(session=session, version_id=version_id)
    return created_count, refreshed
