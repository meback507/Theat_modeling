"""Review lifecycle application service: threats, state machine, bulk, comments, requirements.

Requirements: FR-R-1, FR-R-2, FR-R-6.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import asc, desc, func, select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.config import AppSettings
from tmp.core.common.db import require_tenant_id, tenant_session
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError, ValidationError
from tmp.core.common.ids import uuid7
from tmp.core.kb.orm import KBMappingORM
from tmp.core.model.enums import Layer, Role, Severity, ThreatState, VerificationState
from tmp.core.model.notifications import (
    NoopWebhookDispatcher,
    WebhookDispatcher,
    emit_notification_in_session,
)
from tmp.core.model.orm import (
    AuditLogORM,
    CommentORM,
    ControlAppliedORM,
    EdgeORM,
    EvidenceORM,
    FactORM,
    ModelVersionORM,
    NodeORM,
    ProjectORM,
    RequirementORM,
    SuppressionCandidateORM,
    TestCaseORM,
    ThreatFactORM,
    ThreatORM,
    ThreatTagORM,
    ThreatTargetORM,
    UserORM,
)
from tmp.core.model.risk import (
    RiskOverrideInput,
    build_risk_override_record,
    compute_residual_risk_from_statuses,
    load_risk_settings_in_session,
)
from tmp.core.model.run_service import _decode_cursor, _encode_cursor
from tmp.engine.attack_tree import AttackTreeDTO, build_attack_tree_for_threat
from tmp.engine.methodology import PastaWorkflowPlan, build_pasta_workflow_plan
from tmp.review.state_machine import extract_mentions, validate_threat_transition


class ThreatTagDTO(BaseModel):
    scheme: str
    code: str


class ThreatControlDTO(BaseModel):
    control_id: str
    status: str | None = None
    evidence_fact_id: uuid.UUID | None = None
    standard_refs: list[str] = Field(default_factory=list)


class ThreatEvidenceDTO(BaseModel):
    id: uuid.UUID
    kind: str
    ref: str
    range: dict[str, Any] | None = None
    input_id: uuid.UUID | None = None
    content_hash: str | None = None
    excerpt_redacted: str | None = None


class ThreatFactDTO(BaseModel):
    id: uuid.UUID
    key: str
    value: Any
    status: str
    confidence: float
    layer: Layer | None = None


class ThreatTestCaseDTO(BaseModel):
    id: uuid.UUID
    threat_id: uuid.UUID
    kind: str | None = None
    title: str | None = None
    spec: dict[str, Any] = Field(default_factory=dict)
    status: str = "draft"


class CommentDTO(BaseModel):
    id: uuid.UUID
    target_kind: str
    target_id: uuid.UUID
    author: uuid.UUID | None = None
    author_name: str | None = None
    author_email: str | None = None
    body: str
    mentions: list[uuid.UUID] = Field(default_factory=list)
    created_at: dt.datetime


class RequirementDTO(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    threat_id: uuid.UUID | None = None
    title: str
    body: str | None = None
    standard_ref: str | None = None
    status: str
    owner: uuid.UUID | None = None
    due_date: dt.date | None = None


class ThreatSummaryDTO(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    version_id: uuid.UUID
    threat_key: str
    title: str
    scenario: str
    weakness_class: str | None = None
    attack_vector: str | None = None
    layer: Layer
    state: ThreatState
    verification: VerificationState
    confidence: float
    likelihood: int | None = None
    impact: int | None = None
    risk_score: float | None = None
    risk_level: Severity | None = None
    residual_risk: Severity | None = None
    unconfirmed_model: bool = False
    assignee: uuid.UUID | None = None
    due_date: dt.date | None = None
    tags: list[ThreatTagDTO] = Field(default_factory=list)
    created_at: dt.datetime


class ThreatDetailDTO(ThreatSummaryDTO):
    risk_factors: dict[str, Any] | None = None
    risk_rationale: str | None = None
    risk_override: dict[str, Any] | None = None
    target_ids: list[uuid.UUID] = Field(default_factory=list)
    evidence: list[ThreatEvidenceDTO] = Field(default_factory=list)
    facts: list[ThreatFactDTO] = Field(default_factory=list)
    controls: list[ThreatControlDTO] = Field(default_factory=list)
    requirements: list[RequirementDTO] = Field(default_factory=list)
    test_cases: list[ThreatTestCaseDTO] = Field(default_factory=list)
    comments: list[CommentDTO] = Field(default_factory=list)


class ThreatListPageDTO(BaseModel):
    items: list[ThreatSummaryDTO] = Field(default_factory=list)
    next_cursor: str | None = None
    total: int = 0


class BulkThreatOutcomeDTO(BaseModel):
    updated_count: int
    updated_ids: list[uuid.UUID] = Field(default_factory=list)
    action: str


def _resolve_mention_users(session: Session, body: str) -> list[uuid.UUID]:
    handles = extract_mentions(body)
    if not handles:
        return []
    users = list(session.scalars(select(UserORM).where(UserORM.is_active.is_(True))).all())
    by_email: dict[str, uuid.UUID] = {}
    by_local: dict[str, uuid.UUID] = {}
    by_name: dict[str, uuid.UUID] = {}
    for u in users:
        em = u.email.lower()
        by_email[em] = u.id
        local = em.split("@", 1)[0]
        by_local.setdefault(local, u.id)
        if u.name:
            by_name.setdefault(u.name.strip().lower(), u.id)

    resolved: list[uuid.UUID] = []
    seen: set[uuid.UUID] = set()
    for token in handles:
        key = token.lower()
        uid = by_email.get(key) or by_local.get(key) or by_name.get(key)
        if uid is not None and uid not in seen:
            seen.add(uid)
            resolved.append(uid)
    return resolved


def _verify_tenant_user(session: Session, user_id: uuid.UUID) -> UserORM:
    user = session.scalar(select(UserORM).where(UserORM.id == user_id))
    if user is None:
        raise NotFoundError(f"Assignee/owner user {user_id} was not found")
    return user


def _to_threat_summary(row: ThreatORM, tags: list[ThreatTagDTO]) -> ThreatSummaryDTO:
    return ThreatSummaryDTO(
        id=row.id,
        project_id=row.project_id,
        version_id=row.version_id,
        threat_key=row.threat_key,
        title=row.title,
        scenario=row.scenario,
        weakness_class=row.weakness_class,
        attack_vector=row.attack_vector,
        layer=row.layer,
        state=row.state,
        verification=row.verification,
        confidence=float(row.confidence),
        likelihood=row.likelihood,
        impact=row.impact,
        risk_score=float(row.risk_score) if row.risk_score is not None else None,
        risk_level=row.risk_level,
        residual_risk=row.residual_risk,
        unconfirmed_model=row.unconfirmed_model,
        assignee=row.assignee,
        due_date=row.due_date,
        tags=tags,
        created_at=row.created_at,
    )


def _to_req_dto(row: RequirementORM) -> RequirementDTO:
    return RequirementDTO(
        id=row.id,
        project_id=row.project_id,
        threat_id=row.threat_id,
        title=row.title,
        body=row.body,
        standard_ref=row.standard_ref,
        status=row.status,
        owner=row.owner,
        due_date=row.due_date,
    )


def _to_comment_dto(
    session: Session,
    row: CommentORM,
    authors: dict[uuid.UUID, UserORM],
) -> CommentDTO:
    author_obj = authors.get(row.author) if row.author is not None else None
    body_text = row.body or ""
    return CommentDTO(
        id=row.id,
        target_kind=row.target_kind or "threat",
        target_id=row.target_id or uuid.UUID(int=0),
        author=row.author,
        author_name=author_obj.name if author_obj else None,
        author_email=author_obj.email if author_obj else None,
        body=body_text,
        mentions=_resolve_mention_users(session, body_text),
        created_at=row.created_at,
    )


class ExpirySweepOutcomeDTO(BaseModel):
    """Counts of expired risk acceptances processed during an expiry sweep (FR-R-5)."""

    as_of_date: dt.date
    expired_count: int
    review_tasks_created: int
    notifications_sent: int
    threat_ids: list[uuid.UUID] = Field(default_factory=list)


class ReviewService:
    """Service coordinating threat lifecycle transitions, comments, bulk ops, and requirements."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None,
        settings: AppSettings | None = None,
        webhook_dispatcher: WebhookDispatcher | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._dispatcher: WebhookDispatcher = webhook_dispatcher or NoopWebhookDispatcher()

    def _record_rejection_and_suppression(
        self,
        session: Session,
        *,
        threat: ThreatORM,
        actor_user_id: uuid.UUID,
        reason: str,
    ) -> None:
        clean_reason = reason.strip()
        meta = dict(threat.risk_override or {})
        meta["rejection_reason"] = clean_reason
        meta["rejected_by"] = str(actor_user_id)
        meta["rejected_at"] = dt.datetime.now(dt.UTC).isoformat()
        threat.risk_override = meta

        existing = session.scalar(
            select(SuppressionCandidateORM).where(
                SuppressionCandidateORM.project_id == threat.project_id,
                SuppressionCandidateORM.threat_key == threat.threat_key,
            )
        )
        if existing is None:
            session.add(
                SuppressionCandidateORM(
                    id=uuid7(),
                    tenant_id=threat.tenant_id,
                    project_id=threat.project_id,
                    threat_key=threat.threat_key,
                    source_threat_id=threat.id,
                    source_version_id=threat.version_id,
                    reason=clean_reason,
                    status="candidate",
                    created_by=actor_user_id,
                )
            )
        else:
            existing.reason = clean_reason
            existing.source_threat_id = threat.id
            existing.source_version_id = threat.version_id
            existing.status = "candidate"
            existing.created_by = actor_user_id

    def _apply_risk_acceptance_metadata(
        self,
        threat: ThreatORM,
        *,
        actor_user_id: uuid.UUID,
        expires_on: dt.date,
        reason: str,
    ) -> None:
        if threat.assignee is None:
            threat.assignee = actor_user_id
        threat.due_date = expires_on
        meta = dict(threat.risk_override or {})
        meta["risk_acceptance"] = {
            "reason": reason.strip(),
            "expires_on": expires_on.isoformat(),
            "accepted_by": str(actor_user_id),
            "owner": str(threat.assignee),
            "accepted_at": dt.datetime.now(dt.UTC).isoformat(),
            "expired": False,
        }
        threat.risk_override = meta

    def _emit_threat_change_notifications(
        self,
        session: Session,
        *,
        threat: ThreatORM,
        prev_state: ThreatState,
        prev_assignee: uuid.UUID | None,
    ) -> None:
        if threat.assignee != prev_assignee and threat.assignee is not None:
            emit_notification_in_session(
                session,
                event_type="threat.assigned",
                title=f"Assigned threat: {threat.title}",
                body=f"Threat {threat.threat_key} was assigned to you for review.",
                project_id=threat.project_id,
                user_id=threat.assignee,
                target_kind="threat",
                target_id=threat.id,
                payload={
                    "threat_id": str(threat.id),
                    "version_id": str(threat.version_id),
                    "assignee": str(threat.assignee),
                    "summary": threat.title,
                },
                dispatcher=self._dispatcher,
            )
        if threat.state != prev_state:
            emit_notification_in_session(
                session,
                event_type="threat.state_changed",
                title=f"Threat state changed to {threat.state.value}",
                body=(
                    f"Threat {threat.threat_key} transitioned from "
                    f"{prev_state.value} to {threat.state.value}."
                ),
                project_id=threat.project_id,
                user_id=threat.assignee,
                target_kind="threat",
                target_id=threat.id,
                payload={
                    "threat_id": str(threat.id),
                    "version_id": str(threat.version_id),
                    "state": threat.state.value,
                    "previous_state": prev_state.value,
                    "summary": threat.title,
                },
                dispatcher=self._dispatcher,
            )

    def _require_factory(self) -> sessionmaker[Session]:
        if self._session_factory is None:
            raise ServiceUnavailableError("Database session factory is not configured")
        return self._session_factory

    def list_version_threats(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
        state: ThreatState | None = None,
        risk: Severity | None = None,
        layer: Layer | None = None,
        tag: str | None = None,
        verification: VerificationState | None = None,
        assignee: uuid.UUID | None = None,
        sort: str = "-risk_score",
        cursor: str | None = None,
        limit: int = 50,
    ) -> ThreatListPageDTO:
        """List filtered, sorted, paginated threats for a model version (`08-API-SPEC.md` §6)."""
        offset = _decode_cursor(cursor)
        capped = max(1, min(limit, 200))

        with tenant_session(self._require_factory(), tenant_id) as session:
            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == version_id)
            )
            if version is None:
                raise NotFoundError(f"Model version {version_id} was not found")

            stmt = select(ThreatORM).where(ThreatORM.version_id == version_id)
            if state is not None:
                stmt = stmt.where(ThreatORM.state == state)
            if risk is not None:
                stmt = stmt.where(ThreatORM.risk_level == risk)
            if layer is not None:
                stmt = stmt.where(ThreatORM.layer == layer)
            if verification is not None:
                stmt = stmt.where(ThreatORM.verification == verification)
            if assignee is not None:
                stmt = stmt.where(ThreatORM.assignee == assignee)
            if tag and tag.strip():
                clean_tag = tag.strip()
                tag_subq = select(ThreatTagORM.threat_id).where(ThreatTagORM.code == clean_tag)
                stmt = stmt.where(ThreatORM.id.in_(tag_subq))

            total = int(session.scalar(select(func.count()).select_from(stmt.subquery())) or 0)

            if sort == "risk_score":
                ordered_stmt = stmt.order_by(asc(ThreatORM.risk_score), asc(ThreatORM.id))
            elif sort == "-confidence":
                ordered_stmt = stmt.order_by(desc(ThreatORM.confidence), asc(ThreatORM.id))
            elif sort == "created_at":
                ordered_stmt = stmt.order_by(asc(ThreatORM.created_at), asc(ThreatORM.id))
            elif sort == "-created_at":
                ordered_stmt = stmt.order_by(desc(ThreatORM.created_at), asc(ThreatORM.id))
            else:
                ordered_stmt = stmt.order_by(
                    desc(ThreatORM.risk_score).nulls_last(), asc(ThreatORM.id)
                )

            rows = list(session.scalars(ordered_stmt.offset(offset).limit(capped)).all())
            ids = [r.id for r in rows]
            tags_by_id: dict[uuid.UUID, list[ThreatTagDTO]] = {}
            if ids:
                for trow in session.scalars(
                    select(ThreatTagORM)
                    .where(ThreatTagORM.threat_id.in_(ids))
                    .order_by(ThreatTagORM.scheme.asc(), ThreatTagORM.code.asc())
                ).all():
                    tags_by_id.setdefault(trow.threat_id, []).append(
                        ThreatTagDTO(scheme=trow.scheme, code=trow.code)
                    )

            items = [_to_threat_summary(r, tags_by_id.get(r.id, [])) for r in rows]
            next_off = offset + len(items)
            next_cur = _encode_cursor(next_off) if next_off < total else None
            return ThreatListPageDTO(items=items, next_cursor=next_cur, total=total)

    def get_threat_detail(
        self,
        *,
        tenant_id: uuid.UUID,
        threat_id: uuid.UUID,
    ) -> ThreatDetailDTO:
        """Load threat dossier including evidence, facts, controls, reqs, tests, and comments."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            threat = session.scalar(select(ThreatORM).where(ThreatORM.id == threat_id))
            if threat is None:
                raise NotFoundError(f"Threat {threat_id} was not found")

            tags = [
                ThreatTagDTO(scheme=t.scheme, code=t.code)
                for t in session.scalars(
                    select(ThreatTagORM)
                    .where(ThreatTagORM.threat_id == threat.id)
                    .order_by(ThreatTagORM.scheme.asc(), ThreatTagORM.code.asc())
                ).all()
            ]
            evidence = [
                ThreatEvidenceDTO(
                    id=ev.id,
                    kind=ev.kind,
                    ref=ev.ref,
                    range=ev.range,
                    input_id=ev.input_id,
                    content_hash=ev.content_hash,
                    excerpt_redacted=ev.excerpt_redacted,
                )
                for ev in session.scalars(
                    select(EvidenceORM).where(
                        EvidenceORM.owner_kind == "threat",
                        EvidenceORM.owner_id == threat.id,
                    )
                ).all()
            ]
            fact_ids = list(
                session.scalars(
                    select(ThreatFactORM.fact_id).where(ThreatFactORM.threat_id == threat.id)
                ).all()
            )
            facts: list[ThreatFactDTO] = []
            if fact_ids:
                facts = [
                    ThreatFactDTO(
                        id=f.id,
                        key=f.key,
                        value=f.value,
                        status=f.status.value,
                        confidence=float(f.confidence),
                        layer=f.layer,
                    )
                    for f in session.scalars(select(FactORM).where(FactORM.id.in_(fact_ids))).all()
                ]

            ctrl_rows = list(
                session.scalars(
                    select(ControlAppliedORM).where(ControlAppliedORM.threat_id == threat.id)
                ).all()
            )
            ctrl_ids = [c.control_id for c in ctrl_rows]
            std_map: dict[str, list[str]] = {}
            if ctrl_ids:
                for m in session.scalars(
                    select(KBMappingORM).where(
                        KBMappingORM.from_source == "mitigations",
                        KBMappingORM.from_code.in_(ctrl_ids),
                    )
                ).all():
                    std_map.setdefault(m.from_code, []).append(f"{m.to_source}:{m.to_code}")
            controls = [
                ThreatControlDTO(
                    control_id=c.control_id,
                    status=c.status,
                    evidence_fact_id=c.evidence_fact_id,
                    standard_refs=sorted(std_map.get(c.control_id, ())),
                )
                for c in ctrl_rows
            ]

            target_ids = list(
                session.scalars(
                    select(ThreatTargetORM.target_id).where(ThreatTargetORM.threat_id == threat.id)
                ).all()
            )
            requirements = [
                _to_req_dto(r)
                for r in session.scalars(
                    select(RequirementORM).where(RequirementORM.threat_id == threat.id)
                ).all()
            ]
            test_cases = [
                ThreatTestCaseDTO(
                    id=tc.id,
                    threat_id=tc.threat_id,
                    kind=tc.kind,
                    title=tc.title,
                    spec=dict(tc.spec),
                    status=tc.status,
                )
                for tc in session.scalars(
                    select(TestCaseORM).where(TestCaseORM.threat_id == threat.id)
                ).all()
            ]
            comment_rows = list(
                session.scalars(
                    select(CommentORM)
                    .where(CommentORM.target_kind == "threat", CommentORM.target_id == threat.id)
                    .order_by(CommentORM.created_at.asc(), CommentORM.id.asc())
                ).all()
            )
            author_ids = {c.author for c in comment_rows if c.author is not None}
            authors = (
                {
                    u.id: u
                    for u in session.scalars(
                        select(UserORM).where(UserORM.id.in_(author_ids))
                    ).all()
                }
                if author_ids
                else {}
            )
            comments = [_to_comment_dto(session, c, authors) for c in comment_rows]
            summary = _to_threat_summary(threat, tags)
            return ThreatDetailDTO(
                **summary.model_dump(),
                risk_factors=dict(threat.risk_factors) if threat.risk_factors is not None else None,
                risk_rationale=threat.risk_rationale,
                risk_override=(
                    dict(threat.risk_override) if threat.risk_override is not None else None
                ),
                target_ids=target_ids,
                evidence=evidence,
                facts=facts,
                controls=controls,
                requirements=requirements,
                test_cases=test_cases,
                comments=comments,
            )

    def patch_threat(
        self,
        *,
        tenant_id: uuid.UUID,
        threat_id: uuid.UUID,
        actor_user_id: uuid.UUID,
        actor_role: Role,
        state: ThreatState | None = None,
        reason: str | None = None,
        expires_on: dt.date | None = None,
        assignee: uuid.UUID | None = None,
        clear_assignee: bool = False,
        due_date: dt.date | None = None,
        risk_override: RiskOverrideInput | None = None,
    ) -> ThreatSummaryDTO:
        """Apply state transition, assignment, due date, or audited risk override (`FR-R-1`)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            threat = session.scalar(
                select(ThreatORM).where(ThreatORM.id == threat_id).with_for_update()
            )
            if threat is None:
                raise NotFoundError(f"Threat {threat_id} was not found")

            prev_state = threat.state
            prev_assignee = threat.assignee
            if state is not None:
                validate_threat_transition(
                    current=threat.state,
                    target=state,
                    reason=reason,
                    expires_on=expires_on,
                    actor_role=actor_role,
                )
                threat.state = state
                if state == ThreatState.REJECTED and reason:
                    self._record_rejection_and_suppression(
                        session,
                        threat=threat,
                        actor_user_id=actor_user_id,
                        reason=reason,
                    )
                elif state == ThreatState.RISK_ACCEPTED and expires_on is not None and reason:
                    self._apply_risk_acceptance_metadata(
                        threat,
                        actor_user_id=actor_user_id,
                        expires_on=expires_on,
                        reason=reason,
                    )

            if clear_assignee:
                threat.assignee = None
            elif assignee is not None:
                _verify_tenant_user(session, assignee)
                threat.assignee = assignee

            if due_date is not None:
                threat.due_date = due_date

            self._emit_threat_change_notifications(
                session,
                threat=threat,
                prev_state=prev_state,
                prev_assignee=prev_assignee,
            )

            if risk_override is not None:
                cfg = load_risk_settings_in_session(session, tid)
                record, scored = build_risk_override_record(
                    override=risk_override,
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
                existing_meta = dict(threat.risk_override or {})
                existing_meta.update(record)
                threat.likelihood = scored.likelihood
                threat.impact = scored.impact
                threat.risk_score = scored.risk_score
                threat.risk_level = scored.risk_level
                threat.residual_risk = residual
                threat.risk_factors = {
                    **dict(threat.risk_factors or {}),
                    **dict(risk_override.factors),
                }
                threat.risk_override = existing_meta

            tags = [
                ThreatTagDTO(scheme=t.scheme, code=t.code)
                for t in session.scalars(
                    select(ThreatTagORM).where(ThreatTagORM.threat_id == threat.id)
                ).all()
            ]
            session.commit()
            session.refresh(threat)
            return _to_threat_summary(threat, tags)

    def add_comment(
        self,
        *,
        tenant_id: uuid.UUID,
        threat_id: uuid.UUID,
        author_id: uuid.UUID,
        body: str,
    ) -> CommentDTO:
        """Create a threat comment and resolve mentioned tenant users (FR-R-2)."""
        clean_body = body.strip()
        if not clean_body:
            raise ValidationError("Comment body cannot be empty")
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            threat = session.scalar(select(ThreatORM).where(ThreatORM.id == threat_id))
            if threat is None:
                raise NotFoundError(f"Threat {threat_id} was not found")

            row = CommentORM(
                id=uuid7(),
                tenant_id=tid,
                target_kind="threat",
                target_id=threat.id,
                author=author_id,
                body=clean_body,
            )
            session.add(row)
            session.flush()
            author_row = session.scalar(select(UserORM).where(UserORM.id == author_id))
            authors = {author_row.id: author_row} if author_row else {}
            dto = _to_comment_dto(session, row, authors)
            session.commit()
            return dto

    def list_comments(
        self,
        *,
        tenant_id: uuid.UUID,
        threat_id: uuid.UUID,
    ) -> list[CommentDTO]:
        """List chronological comments attached to a threat (FR-R-2)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            threat = session.scalar(select(ThreatORM).where(ThreatORM.id == threat_id))
            if threat is None:
                raise NotFoundError(f"Threat {threat_id} was not found")
            rows = list(
                session.scalars(
                    select(CommentORM)
                    .where(CommentORM.target_kind == "threat", CommentORM.target_id == threat.id)
                    .order_by(CommentORM.created_at.asc(), CommentORM.id.asc())
                ).all()
            )
            author_ids = {r.author for r in rows if r.author is not None}
            authors = (
                {
                    u.id: u
                    for u in session.scalars(
                        select(UserORM).where(UserORM.id.in_(author_ids))
                    ).all()
                }
                if author_ids
                else {}
            )
            return [_to_comment_dto(session, r, authors) for r in rows]

    def bulk_update_threats(
        self,
        *,
        tenant_id: uuid.UUID,
        threat_ids: list[uuid.UUID],
        action: str,
        value: Any,
        reason: str | None,
        expires_on: dt.date | None,
        actor_user_id: uuid.UUID,
        actor_role: Role,
    ) -> BulkThreatOutcomeDTO:
        """Atomically apply bulk state, assignment, or due_date actions across selected threats."""
        unique_ids = list(dict.fromkeys(threat_ids))
        if not unique_ids:
            raise ValidationError("Provide at least one threat ID")

        with tenant_session(self._require_factory(), tenant_id) as session:
            rows = list(
                session.scalars(
                    select(ThreatORM).where(ThreatORM.id.in_(unique_ids)).with_for_update()
                ).all()
            )
            if len(rows) != len(unique_ids):
                found = {r.id for r in rows}
                missing = [str(uid) for uid in unique_ids if uid not in found]
                raise NotFoundError(f"Threats not found: {', '.join(missing)}")

            if action in {"set_state", "state"}:
                try:
                    target_state = ThreatState(str(value))
                except ValueError as exc:
                    raise ValidationError(f"Invalid target threat state '{value}'") from exc
                for r in rows:
                    validate_threat_transition(
                        current=r.state,
                        target=target_state,
                        reason=reason,
                        expires_on=expires_on,
                        actor_role=actor_role,
                    )
                for r in rows:
                    prev_s = r.state
                    prev_a = r.assignee
                    r.state = target_state
                    if target_state == ThreatState.REJECTED and reason:
                        self._record_rejection_and_suppression(
                            session,
                            threat=r,
                            actor_user_id=actor_user_id,
                            reason=reason,
                        )
                    elif (
                        target_state == ThreatState.RISK_ACCEPTED
                        and expires_on is not None
                        and reason
                    ):
                        self._apply_risk_acceptance_metadata(
                            r,
                            actor_user_id=actor_user_id,
                            expires_on=expires_on,
                            reason=reason,
                        )
                    self._emit_threat_change_notifications(
                        session,
                        threat=r,
                        prev_state=prev_s,
                        prev_assignee=prev_a,
                    )

            elif action in {"assign", "set_assignee"}:
                if value is None:
                    for r in rows:
                        r.assignee = None
                else:
                    try:
                        assignee_uid = uuid.UUID(str(value))
                    except ValueError as exc:
                        raise ValidationError("Assignee must be a valid UUID or null") from exc
                    _verify_tenant_user(session, assignee_uid)
                    for r in rows:
                        prev_a = r.assignee
                        r.assignee = assignee_uid
                        self._emit_threat_change_notifications(
                            session,
                            threat=r,
                            prev_state=r.state,
                            prev_assignee=prev_a,
                        )

            elif action in {"set_due_date", "due_date"}:
                if value is None:
                    for r in rows:
                        r.due_date = None
                else:
                    try:
                        parsed_due = (
                            value
                            if isinstance(value, dt.date)
                            else dt.date.fromisoformat(str(value))
                        )
                    except ValueError as exc:
                        raise ValidationError("due_date must be YYYY-MM-DD") from exc
                    for r in rows:
                        r.due_date = parsed_due
            else:
                raise ValidationError(f"Unsupported bulk action '{action}'")

            session.commit()
            _ = actor_user_id
            return BulkThreatOutcomeDTO(
                updated_count=len(rows),
                updated_ids=unique_ids,
                action=action,
            )

    def list_project_requirements(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
    ) -> list[RequirementDTO]:
        """List all security requirements tracked on a project (FR-R-6)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            proj = session.scalar(select(ProjectORM).where(ProjectORM.id == project_id))
            if proj is None:
                raise NotFoundError(f"Project {project_id} was not found")
            rows = list(
                session.scalars(
                    select(RequirementORM)
                    .where(RequirementORM.project_id == project_id)
                    .order_by(RequirementORM.id.asc())
                ).all()
            )
            return [_to_req_dto(r) for r in rows]

    def create_project_requirement(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        threat_id: uuid.UUID | None,
        title: str,
        body: str | None,
        standard_ref: str | None,
        owner: uuid.UUID | None,
        due_date: dt.date | None,
    ) -> RequirementDTO:
        """Create a security requirement tied to a project and optional threat (FR-R-6)."""
        clean_title = title.strip()
        if not clean_title:
            raise ValidationError("Requirement title cannot be empty")
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            proj = session.scalar(select(ProjectORM).where(ProjectORM.id == project_id))
            if proj is None:
                raise NotFoundError(f"Project {project_id} was not found")
            if threat_id is not None:
                threat = session.scalar(
                    select(ThreatORM).where(
                        ThreatORM.id == threat_id,
                        ThreatORM.project_id == project_id,
                    )
                )
                if threat is None:
                    raise NotFoundError(f"Threat {threat_id} was not found in project")
            if owner is not None:
                _verify_tenant_user(session, owner)

            row = RequirementORM(
                id=uuid7(),
                tenant_id=tid,
                project_id=project_id,
                threat_id=threat_id,
                title=clean_title,
                body=body.strip() if body else None,
                standard_ref=standard_ref.strip() if standard_ref else None,
                status="open",
                owner=owner,
                due_date=due_date,
            )
            session.add(row)
            session.commit()
            return _to_req_dto(row)

    def update_project_requirement(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        requirement_id: uuid.UUID,
        title: str | None = None,
        body: str | None = None,
        standard_ref: str | None = None,
        status: str | None = None,
        owner: uuid.UUID | None = None,
        due_date: dt.date | None = None,
    ) -> RequirementDTO:
        """Update owner, status, standard reference, or due date on a requirement (FR-R-6)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = session.scalar(
                select(RequirementORM)
                .where(
                    RequirementORM.id == requirement_id,
                    RequirementORM.project_id == project_id,
                )
                .with_for_update()
            )
            if row is None:
                raise NotFoundError(f"Requirement {requirement_id} was not found")
            if title is not None:
                clean = title.strip()
                if not clean:
                    raise ValidationError("Requirement title cannot be empty")
                row.title = clean
            if body is not None:
                row.body = body
            if standard_ref is not None:
                row.standard_ref = standard_ref
            if status is not None:
                if status not in {"open", "in_progress", "done", "wont_fix"}:
                    raise ValidationError(f"Unsupported requirement status '{status}'")
                row.status = status
            if owner is not None:
                _verify_tenant_user(session, owner)
                row.owner = owner
            if due_date is not None:
                row.due_date = due_date
            session.commit()
            return _to_req_dto(row)

    def list_threat_test_cases(
        self,
        *,
        tenant_id: uuid.UUID,
        threat_id: uuid.UUID,
    ) -> list[ThreatTestCaseDTO]:
        """List generated verification/security test cases for a threat (`08-API-SPEC.md` §6)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            threat = session.scalar(select(ThreatORM).where(ThreatORM.id == threat_id))
            if threat is None:
                raise NotFoundError(f"Threat {threat_id} was not found")
            rows = list(
                session.scalars(
                    select(TestCaseORM)
                    .where(TestCaseORM.threat_id == threat.id)
                    .order_by(TestCaseORM.id.asc())
                ).all()
            )
            return [
                ThreatTestCaseDTO(
                    id=tc.id,
                    threat_id=tc.threat_id,
                    kind=tc.kind,
                    title=tc.title,
                    spec=dict(tc.spec),
                    status=tc.status,
                )
                for tc in rows
            ]

    def accept_threat_risk(
        self,
        *,
        tenant_id: uuid.UUID,
        threat_id: uuid.UUID,
        expires_on: dt.date,
        reason: str,
        actor_user_id: uuid.UUID,
        actor_role: Role,
    ) -> ThreatSummaryDTO:
        """Accept risk on a threat with Security Lead authorization and expiry date (FR-R-5)."""
        return self.patch_threat(
            tenant_id=tenant_id,
            threat_id=threat_id,
            actor_user_id=actor_user_id,
            actor_role=actor_role,
            state=ThreatState.RISK_ACCEPTED,
            reason=reason,
            expires_on=expires_on,
        )

    def sweep_expired_risk_acceptances(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID | None = None,
        as_of_date: dt.date | None = None,
        actor_user_id: uuid.UUID | None = None,
    ) -> ExpirySweepOutcomeDTO:
        """Expire past-due risk acceptances, spawn review requirements, and notify (FR-R-5)."""
        ref_date = as_of_date or dt.datetime.now(dt.UTC).date()
        expired_ids: list[uuid.UUID] = []
        tasks_created = 0
        notifications_sent = 0

        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            stmt = select(ThreatORM).where(ThreatORM.state == ThreatState.RISK_ACCEPTED)
            if project_id is not None:
                stmt = stmt.where(ThreatORM.project_id == project_id)
            accepted_rows = list(session.scalars(stmt.with_for_update()).all())

            for threat in accepted_rows:
                meta = dict(threat.risk_override or {})
                acc_meta = meta.get("risk_acceptance")
                exp_date: dt.date | None = threat.due_date
                if isinstance(acc_meta, dict) and acc_meta.get("expires_on"):
                    try:
                        exp_date = dt.date.fromisoformat(str(acc_meta["expires_on"]))
                    except ValueError:
                        pass
                if exp_date is None or exp_date > ref_date:
                    continue

                prev_state = threat.state
                threat.state = ThreatState.PROPOSED
                if isinstance(acc_meta, dict):
                    updated_acc = dict(acc_meta)
                    updated_acc["expired"] = True
                    updated_acc["expired_on"] = ref_date.isoformat()
                    meta["risk_acceptance"] = updated_acc
                    threat.risk_override = meta

                owner_id = threat.assignee
                task_title = f"Review expired risk acceptance: {threat.title}"[:240]
                req = RequirementORM(
                    id=uuid7(),
                    tenant_id=tid,
                    project_id=threat.project_id,
                    threat_id=threat.id,
                    title=task_title,
                    body=(
                        f"Risk acceptance expired on {exp_date.isoformat()}. "
                        f"Re-evaluate threat {threat.threat_key}."
                    ),
                    standard_ref="TMP-RISK-EXPIRY",
                    status="open",
                    owner=owner_id,
                    due_date=ref_date + dt.timedelta(days=7),
                )
                session.add(req)
                tasks_created += 1

                emit_notification_in_session(
                    session,
                    event_type="risk_acceptance.expiring",
                    title=f"Risk acceptance expired: {threat.title}",
                    body=(
                        f"Risk acceptance for {threat.threat_key} expired on "
                        f"{exp_date.isoformat()}."
                    ),
                    project_id=threat.project_id,
                    user_id=owner_id,
                    target_kind="threat",
                    target_id=threat.id,
                    payload={
                        "threat_id": str(threat.id),
                        "version_id": str(threat.version_id),
                        "owner": str(owner_id) if owner_id else None,
                        "expires_on": exp_date.isoformat(),
                        "previous_state": prev_state.value,
                        "state": ThreatState.PROPOSED.value,
                        "summary": threat.title,
                    },
                    dispatcher=self._dispatcher,
                )
                notifications_sent += 1

                session.add(
                    AuditLogORM(
                        tenant_id=tid,
                        actor=actor_user_id,
                        action="threat.risk_acceptance_expired",
                        target_kind="threat",
                        target_id=threat.id,
                        summary={
                            "expires_on": exp_date.isoformat(),
                            "requirement_id": str(req.id),
                            "owner": str(owner_id) if owner_id else None,
                        },
                    )
                )
                expired_ids.append(threat.id)

            session.commit()

        return ExpirySweepOutcomeDTO(
            as_of_date=ref_date,
            expired_count=len(expired_ids),
            review_tasks_created=tasks_created,
            notifications_sent=notifications_sent,
            threat_ids=expired_ids,
        )

    def get_threat_attack_tree(
        self,
        *,
        tenant_id: uuid.UUID,
        threat_id: uuid.UUID,
    ) -> AttackTreeDTO:
        """Build an evidence-grounded AND/OR attack tree for one threat (FR-T-11)."""
        dossier = self.get_threat_detail(tenant_id=tenant_id, threat_id=threat_id)
        with tenant_session(self._require_factory(), tenant_id) as session:
            target_names: list[str] = []
            if dossier.target_ids:
                node_rows = session.scalars(
                    select(NodeORM).where(NodeORM.id.in_(dossier.target_ids))
                ).all()
                edge_rows = session.scalars(
                    select(EdgeORM).where(EdgeORM.id.in_(dossier.target_ids))
                ).all()
                target_names.extend(n.stable_key for n in node_rows)
                target_names.extend(e.stable_key for e in edge_rows)

            ev_rows = list(
                session.scalars(
                    select(EvidenceORM).where(
                        EvidenceORM.owner_kind == "fact",
                        EvidenceORM.owner_id.in_(
                            [f.id for f in dossier.facts] or [uuid.UUID(int=0)]
                        ),
                    )
                ).all()
            )
            ev_by_fact: dict[uuid.UUID, list[str]] = {}
            for ev in ev_rows:
                ev_by_fact.setdefault(ev.owner_id, []).append(ev.ref)

            fact_rows = list(
                session.scalars(
                    select(FactORM).where(
                        FactORM.id.in_([f.id for f in dossier.facts] or [uuid.UUID(int=0)])
                    )
                ).all()
            )
            searched_by_fact = {f.id: list(f.searched or []) for f in fact_rows}

        return build_attack_tree_for_threat(
            threat_id=dossier.id,
            threat_key=dossier.threat_key,
            title=dossier.title,
            weakness_class=dossier.weakness_class or "unclassified",
            attack_vector=dossier.attack_vector or "unspecified",
            state=dossier.state,
            verification=dossier.verification,
            target_names=sorted(set(target_names)),
            facts=[
                {
                    "id": str(f.id),
                    "key": f.key,
                    "value": f.value,
                    "status": f.status,
                    "searched": searched_by_fact.get(f.id, []),
                    "evidence_refs": ev_by_fact.get(f.id, [e.ref for e in dossier.evidence[:2]]),
                }
                for f in dossier.facts
            ],
            controls=[
                {
                    "control_id": c.control_id,
                    "status": c.status,
                    "standard_refs": c.standard_refs,
                }
                for c in dossier.controls
            ],
            tags=[(t.scheme, t.code) for t in dossier.tags],
            requirements=[{"title": r.title, "status": r.status} for r in dossier.requirements],
        )

    def get_pasta_workflow(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
    ) -> PastaWorkflowPlan:
        """Organize a version's graph, facts, and threats across PASTA Stages 1-7 (FR-T-12)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            ver = session.scalar(select(ModelVersionORM).where(ModelVersionORM.id == version_id))
            if ver is None:
                raise NotFoundError(f"Model version {version_id} was not found")
            proj = session.scalar(select(ProjectORM).where(ProjectORM.id == ver.project_id))
            methodology = str((proj.methodology if proj is not None else None) or "stride")

            nodes = list(
                session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all()
            )
            edges = list(
                session.scalars(select(EdgeORM).where(EdgeORM.version_id == version_id)).all()
            )
            facts = list(
                session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all()
            )
            threats = list(
                session.scalars(select(ThreatORM).where(ThreatORM.version_id == version_id)).all()
            )
            tids = [t.id for t in threats]
            tags_by_threat: dict[uuid.UUID, list[dict[str, str]]] = {}
            ctrl_counts: dict[uuid.UUID, int] = {}
            if tids:
                for tg in session.scalars(
                    select(ThreatTagORM).where(ThreatTagORM.threat_id.in_(tids))
                ).all():
                    tags_by_threat.setdefault(tg.threat_id, []).append(
                        {"scheme": tg.scheme, "code": tg.code}
                    )
                for ctrl in session.scalars(
                    select(ControlAppliedORM).where(ControlAppliedORM.threat_id.in_(tids))
                ).all():
                    ctrl_counts[ctrl.threat_id] = ctrl_counts.get(ctrl.threat_id, 0) + 1

            return build_pasta_workflow_plan(
                methodology=methodology,
                nodes=[
                    {
                        "stable_key": n.stable_key,
                        "name": n.name,
                        "type": n.type,
                        "layer": n.layer.value if n.layer else "",
                    }
                    for n in nodes
                ],
                edges=[{"stable_key": e.stable_key, "type": e.type} for e in edges],
                facts=[
                    {
                        "key": f.key,
                        "value": f.value,
                        "layer": f.layer.value if f.layer else "",
                    }
                    for f in facts
                ],
                threats=[
                    {
                        "id": str(t.id),
                        "threat_key": t.threat_key,
                        "title": t.title,
                        "weakness_class": t.weakness_class,
                        "attack_vector": t.attack_vector,
                        "layer": t.layer.value,
                        "risk_level": t.risk_level.value if t.risk_level else None,
                        "verification": t.verification.value,
                        "tags": tags_by_threat.get(t.id, []),
                        "control_count": ctrl_counts.get(t.id, 0),
                    }
                    for t in threats
                ],
            )
