"""Repository for threats, links, tags, controls, requirements, test cases, and comments.

Requirements: FR-A-6, FR-M-1, FR-T-4, FR-R-1, FR-R-6.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.common.db import require_tenant_id
from tmp.core.common.ids import uuid7
from tmp.core.model.enums import Layer, ThreatState, VerificationState
from tmp.core.model.orm import (
    CommentORM,
    ControlAppliedORM,
    EvidenceORM,
    RequirementORM,
    TestCaseORM,
    ThreatFactORM,
    ThreatORM,
    ThreatTagORM,
    ThreatTargetORM,
)
from tmp.core.model.provenance import EvidenceInput, validate_threat_evidence


class ThreatRepository:
    """Repository for threat register items and their supporting links."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_threat(
        self,
        *,
        project_id: uuid.UUID,
        version_id: uuid.UUID,
        threat_key: str,
        title: str,
        scenario: str,
        layer: Layer,
        state: ThreatState,
        verification: VerificationState,
        confidence: float,
        evidence: Sequence[EvidenceInput],
        weakness_class: str | None = None,
        attack_vector: str | None = None,
        target_links: Sequence[tuple[str, uuid.UUID]] = (),
        fact_ids: Sequence[uuid.UUID] = (),
        tags: Sequence[tuple[str, str]] = (),
        controls: Sequence[tuple[str, str | None, uuid.UUID | None]] = (),
        unconfirmed_model: bool = False,
    ) -> ThreatORM:
        validate_threat_evidence(evidence=evidence)
        tid = require_tenant_id(self._session)
        threat_id = uuid7()
        threat = ThreatORM(
            id=threat_id,
            tenant_id=tid,
            project_id=project_id,
            version_id=version_id,
            threat_key=threat_key,
            title=title,
            scenario=scenario,
            weakness_class=weakness_class,
            attack_vector=attack_vector,
            layer=layer,
            state=state,
            verification=verification,
            confidence=confidence,
            unconfirmed_model=unconfirmed_model,
        )
        self._session.add(threat)
        self._session.flush()
        for item in evidence:
            self._session.add(
                EvidenceORM(
                    id=uuid7(),
                    tenant_id=tid,
                    owner_kind="threat",
                    owner_id=threat_id,
                    kind=item.kind,
                    ref=item.ref,
                    range=item.range,
                    input_id=item.input_id,
                    content_hash=item.content_hash,
                    excerpt_redacted=item.excerpt_redacted,
                )
            )
        for target_kind, target_id in target_links:
            self._session.add(
                ThreatTargetORM(
                    tenant_id=tid,
                    threat_id=threat_id,
                    target_kind=target_kind,
                    target_id=target_id,
                )
            )
        for fact_id in fact_ids:
            self._session.add(ThreatFactORM(tenant_id=tid, threat_id=threat_id, fact_id=fact_id))
        for scheme, code in tags:
            self._session.add(
                ThreatTagORM(tenant_id=tid, threat_id=threat_id, scheme=scheme, code=code)
            )
        for control_id, status, ev_fact_id in controls:
            self._session.add(
                ControlAppliedORM(
                    tenant_id=tid,
                    threat_id=threat_id,
                    control_id=control_id,
                    status=status,
                    evidence_fact_id=ev_fact_id,
                )
            )
        self._session.flush()
        return threat

    def get_threat(self, threat_id: uuid.UUID) -> ThreatORM | None:
        return self._session.scalar(select(ThreatORM).where(ThreatORM.id == threat_id))

    def list_threats(self, version_id: uuid.UUID) -> list[ThreatORM]:
        return list(
            self._session.scalars(select(ThreatORM).where(ThreatORM.version_id == version_id)).all()
        )

    def create_requirement(
        self,
        *,
        project_id: uuid.UUID,
        threat_id: uuid.UUID | None,
        title: str,
        body: str | None = None,
        standard_ref: str | None = None,
    ) -> RequirementORM:
        tid = require_tenant_id(self._session)
        row = RequirementORM(
            id=uuid7(),
            tenant_id=tid,
            project_id=project_id,
            threat_id=threat_id,
            title=title,
            body=body,
            standard_ref=standard_ref,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def list_requirements(self, project_id: uuid.UUID) -> list[RequirementORM]:
        return list(
            self._session.scalars(
                select(RequirementORM).where(RequirementORM.project_id == project_id)
            ).all()
        )

    def create_test_case(
        self,
        *,
        threat_id: uuid.UUID,
        kind: str | None,
        title: str | None,
        spec: dict[str, Any],
    ) -> TestCaseORM:
        tid = require_tenant_id(self._session)
        row = TestCaseORM(
            id=uuid7(),
            tenant_id=tid,
            threat_id=threat_id,
            kind=kind,
            title=title,
            spec=spec,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def list_test_cases(self, threat_id: uuid.UUID) -> list[TestCaseORM]:
        return list(
            self._session.scalars(
                select(TestCaseORM).where(TestCaseORM.threat_id == threat_id)
            ).all()
        )

    def create_comment(
        self,
        *,
        target_kind: str,
        target_id: uuid.UUID,
        author: uuid.UUID | None,
        body: str,
    ) -> CommentORM:
        tid = require_tenant_id(self._session)
        row = CommentORM(
            id=uuid7(),
            tenant_id=tid,
            target_kind=target_kind,
            target_id=target_id,
            author=author,
            body=body,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def list_comments(self, target_kind: str, target_id: uuid.UUID) -> list[CommentORM]:
        stmt = select(CommentORM).where(
            CommentORM.target_kind == target_kind,
            CommentORM.target_id == target_id,
        )
        return list(self._session.scalars(stmt).all())
