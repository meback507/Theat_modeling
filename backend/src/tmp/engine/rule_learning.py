"""Feature-flagged Rule Learning service (`P-RULE-PROPOSE`, `FR-C-14`).

LLM-proposed YAML rules are strictly stored as unapproved drafts, executed
against isolated positive and negative graph test cases, and only included in
candidate generation after tests pass and a human Admin or Security Lead
approves.

Requirements: FR-C-14, FR-L-2, FR-L-3, FR-L-4.
"""

from __future__ import annotations

import datetime as dt
import uuid
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.config import AppSettings
from tmp.core.common.db import tenant_session
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError, ValidationError
from tmp.core.kb.orm import DraftRuleORM
from tmp.core.kb.repositories import KBRepository
from tmp.core.kb.rules_loader import (
    default_rules_dir,
    parse_rule_test_graph,
    validate_rule_payload,
)
from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.llm.prompts import DataBlock
from tmp.core.llm.providers import LLMProvider
from tmp.core.model.platform_settings import load_effective_llm_settings
from tmp.engine.evaluator import evaluate_rules_on_graph


class DraftRuleDTO(BaseModel):
    """Serializable draft or approved learned rule record (FR-C-14)."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    project_id: uuid.UUID | None = None
    rule_id: str
    pack: str
    title: str
    rule_yaml: str
    positive_cases: list[dict[str, Any]] = Field(default_factory=list)
    negative_cases: list[dict[str, Any]] = Field(default_factory=list)
    rationale: str = ""
    source_fact_key: str | None = None
    evidence_refs: list[dict[str, Any]] = Field(default_factory=list)
    status: str
    tests_passed: bool = False
    test_results: dict[str, Any] = Field(default_factory=dict)
    proposed_by: uuid.UUID | None = None
    approved_by: uuid.UUID | None = None
    approved_at: dt.datetime | None = None
    rejected_reason: str | None = None
    created_at: dt.datetime


def _to_dto(row: DraftRuleORM) -> DraftRuleDTO:
    return DraftRuleDTO(
        id=row.id,
        tenant_id=row.tenant_id,
        project_id=row.project_id,
        rule_id=row.rule_id,
        pack=row.pack,
        title=row.title,
        rule_yaml=row.rule_yaml,
        positive_cases=[dict(c) for c in (row.positive_cases or []) if isinstance(c, dict)],
        negative_cases=[dict(c) for c in (row.negative_cases or []) if isinstance(c, dict)],
        rationale=row.rationale,
        source_fact_key=row.source_fact_key,
        evidence_refs=[dict(e) for e in (row.evidence_refs or []) if isinstance(e, dict)],
        status=row.status,
        tests_passed=bool(row.tests_passed),
        test_results=dict(row.test_results or {}),
        proposed_by=row.proposed_by,
        approved_by=row.approved_by,
        approved_at=row.approved_at,
        rejected_reason=row.rejected_reason,
        created_at=row.created_at,
    )


def evaluate_draft_rule_tests(
    *,
    rule_yaml: str,
    positive_cases: list[dict[str, Any]],
    negative_cases: list[dict[str, Any]],
    rules_dir: Path | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Validate rule YAML against rule.schema.json and run positive/negative graph tests."""
    if not rule_yaml.strip():
        return False, {
            "error": "empty_rule_yaml",
            "positive_total": len(positive_cases),
            "positive_passed": 0,
            "negative_total": len(negative_cases),
            "negative_passed": 0,
            "failures": ["Rule YAML is empty"],
        }

    try:
        parsed_raw = yaml.safe_load(rule_yaml)
        rule = validate_rule_payload(parsed_raw, rules_dir=rules_dir)
    except Exception as exc:
        return False, {
            "error": str(exc),
            "positive_total": len(positive_cases),
            "positive_passed": 0,
            "negative_total": len(negative_cases),
            "negative_passed": 0,
            "failures": [f"Schema error: {exc}"],
        }

    failures: list[str] = []
    pos_passed = 0
    neg_passed = 0

    for idx, case in enumerate(positive_cases):
        cname = str(case.get("name") or f"pos_{idx + 1}")
        try:
            proj_id, nodes, edges, facts = parse_rule_test_graph(dict(case.get("graph") or {}))
            expect = dict(case.get("expect") or {"emitted": 1})
            expected_min = max(1, int(expect.get("emitted", 1)))
            cands = evaluate_rules_on_graph(
                rules=[rule],
                nodes=nodes,
                edges=edges,
                facts=facts,
                project_id=proj_id,
            )
            if len(cands) >= expected_min:
                pos_passed += 1
            else:
                failures.append(
                    f"Positive case '{cname}' emitted {len(cands)} candidates "
                    f"(expected >= {expected_min})"
                )
        except Exception as exc:
            failures.append(f"Positive case '{cname}' invalid graph: {exc}")

    for idx, case in enumerate(negative_cases):
        cname = str(case.get("name") or f"neg_{idx + 1}")
        try:
            proj_id, nodes, edges, facts = parse_rule_test_graph(dict(case.get("graph") or {}))
            cands = evaluate_rules_on_graph(
                rules=[rule],
                nodes=nodes,
                edges=edges,
                facts=facts,
                project_id=proj_id,
            )
            if len(cands) == 0:
                neg_passed += 1
            else:
                failures.append(
                    f"Negative case '{cname}' falsely emitted {len(cands)} candidates (expected 0)"
                )
        except Exception as exc:
            failures.append(f"Negative case '{cname}' invalid graph: {exc}")

    if not positive_cases:
        failures.append("At least one positive test case is required")
    if not negative_cases:
        failures.append("At least one negative test case is required")

    all_passed = (
        len(failures) == 0
        and len(positive_cases) > 0
        and len(negative_cases) > 0
        and pos_passed == len(positive_cases)
        and neg_passed == len(negative_cases)
    )
    return all_passed, {
        "rule_id": rule.id,
        "positive_total": len(positive_cases),
        "positive_passed": pos_passed,
        "negative_total": len(negative_cases),
        "negative_passed": neg_passed,
        "failures": failures,
    }


class RuleLearningService:
    """Orchestrates P-RULE-PROPOSE drafting, snippet testing, and human approval (FR-C-14)."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None,
        settings: AppSettings,
        rules_dir: Path | None = None,
        provider: LLMProvider | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._rules_dir = rules_dir or default_rules_dir()
        self._provider = provider

    def _require_factory(self) -> sessionmaker[Session]:
        if self._session_factory is None:
            raise ServiceUnavailableError("Database is not configured")
        return self._session_factory

    def _require_enabled(self) -> None:
        if not self._settings.features.rule_learning:
            raise NotFoundError("Rule learning feature is not enabled")

    def propose_draft_rule(
        self,
        *,
        tenant_id: uuid.UUID,
        actor_user_id: uuid.UUID,
        project_id: uuid.UUID | None,
        fact_key: str,
        evidence_excerpt: str,
        evidence_ref: str,
        provider: LLMProvider | None = None,
    ) -> DraftRuleDTO:
        """Invoke P-RULE-PROPOSE and store the validated rule strictly as draft/tested."""
        self._require_enabled()
        factory = self._require_factory()
        blocks = [
            DataBlock(
                kind="file",
                ref=evidence_ref,
                start_line=1,
                end_line=max(1, evidence_excerpt.count("\n") + 1),
                content=evidence_excerpt,
            )
        ]

        with tenant_session(factory, tenant_id) as session:
            eff_settings, _ = load_effective_llm_settings(session, self._settings)
            gateway = LLMGateway(
                settings=eff_settings,
                provider=provider or self._provider,
            )
            outcome = gateway.invoke(
                GatewayRequest(
                    prompt_id="P-RULE-PROPOSE",
                    prompt_version="v1",
                    variables={
                        "fact_key": fact_key,
                        "evidence_ref": evidence_ref,
                    },
                    data_blocks=blocks,
                    stage="rule_learning",
                ),
                session=session,
            )
            data = dict(outcome.data or {})
            rule_yaml = str(data.get("rule_yaml") or "").strip()
            positive_cases = [
                dict(c) for c in (data.get("positive_cases") or []) if isinstance(c, dict)
            ]
            negative_cases = [
                dict(c) for c in (data.get("negative_cases") or []) if isinstance(c, dict)
            ]
            rationale = str(data.get("rationale") or "")

            tests_passed, test_results = evaluate_draft_rule_tests(
                rule_yaml=rule_yaml,
                positive_cases=positive_cases,
                negative_cases=negative_cases,
                rules_dir=self._rules_dir,
            )
            # Validate rule metadata for readable draft card even if test cases failed
            parsed_meta: dict[str, Any] = {}
            if rule_yaml:
                try:
                    loaded_yaml = yaml.safe_load(rule_yaml)
                    if isinstance(loaded_yaml, dict):
                        parsed_meta = loaded_yaml
                except yaml.YAMLError:
                    parsed_meta = {}
            rule_id = str(parsed_meta.get("id") or f"LEARN-{uuid.uuid4().hex[:8].upper()}")
            pack = str(parsed_meta.get("pack") or "learned")
            title = str(parsed_meta.get("title") or f"Draft rule for {fact_key}")
            status = "tested" if tests_passed else "draft"

            kb_repo = KBRepository(session)
            if kb_repo.get_draft_rule_by_rule_id(rule_id) is not None:
                rule_id = f"{rule_id}-{uuid.uuid4().hex[:4].upper()}"
            row = kb_repo.create_draft_rule(
                tenant_id=tenant_id,
                project_id=project_id,
                rule_id=rule_id,
                pack=pack,
                title=title,
                rule_yaml=rule_yaml,
                positive_cases=positive_cases,
                negative_cases=negative_cases,
                rationale=rationale,
                source_fact_key=fact_key,
                evidence_refs=[{"kind": "file", "ref": evidence_ref}],
                status=status,
                tests_passed=tests_passed,
                test_results=test_results,
                proposed_by=actor_user_id,
            )
            session.commit()
            session.refresh(row)
            return _to_dto(row)

    def list_drafts(
        self,
        *,
        tenant_id: uuid.UUID,
        status: str | None = None,
        project_id: uuid.UUID | None = None,
    ) -> list[DraftRuleDTO]:
        self._require_enabled()
        with tenant_session(self._require_factory(), tenant_id) as session:
            rows = KBRepository(session).list_draft_rules(status=status, project_id=project_id)
            return [_to_dto(r) for r in rows]

    def run_draft_tests(
        self,
        *,
        tenant_id: uuid.UUID,
        draft_id: uuid.UUID,
        rule_yaml: str | None = None,
        positive_cases: list[dict[str, Any]] | None = None,
        negative_cases: list[dict[str, Any]] | None = None,
    ) -> DraftRuleDTO:
        self._require_enabled()
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = KBRepository(session).get_draft_rule(draft_id)
            if row is None:
                raise NotFoundError(f"Draft rule {draft_id} was not found")

            effective_yaml = rule_yaml if rule_yaml is not None else row.rule_yaml
            effective_pos = (
                positive_cases if positive_cases is not None else list(row.positive_cases or [])
            )
            effective_neg = (
                negative_cases if negative_cases is not None else list(row.negative_cases or [])
            )

            passed, summary = evaluate_draft_rule_tests(
                rule_yaml=effective_yaml,
                positive_cases=effective_pos,
                negative_cases=effective_neg,
                rules_dir=self._rules_dir,
            )
            row.rule_yaml = effective_yaml
            row.positive_cases = effective_pos
            row.negative_cases = effective_neg
            row.tests_passed = passed
            row.test_results = summary
            row.status = "tested" if passed else "draft"
            # Reset prior approval whenever tests fail or rule changes
            row.approved_by = None
            row.approved_at = None
            row.updated_at = dt.datetime.now(dt.UTC)
            session.commit()
            session.refresh(row)
            return _to_dto(row)

    def review_draft(
        self,
        *,
        tenant_id: uuid.UUID,
        draft_id: uuid.UUID,
        approve: bool,
        actor_user_id: uuid.UUID,
        reason: str | None = None,
    ) -> DraftRuleDTO:
        """Approve (only when schema & unit tests pass) or reject a draft rule (`FR-C-14`)."""
        self._require_enabled()
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = KBRepository(session).get_draft_rule(draft_id)
            if row is None:
                raise NotFoundError(f"Draft rule {draft_id} was not found")

            if approve:
                passed, summary = evaluate_draft_rule_tests(
                    rule_yaml=row.rule_yaml,
                    positive_cases=list(row.positive_cases or []),
                    negative_cases=list(row.negative_cases or []),
                    rules_dir=self._rules_dir,
                )
                row.tests_passed = passed
                row.test_results = summary
                if not passed:
                    row.status = "draft"
                    session.commit()
                    raise ValidationError(
                        "Draft rule cannot be approved until schema validation and all "
                        "positive/negative tests pass"
                    )
                row.status = "approved"
                row.approved_by = actor_user_id
                row.approved_at = dt.datetime.now(dt.UTC)
                row.rejected_reason = None
            else:
                row.status = "rejected"
                row.approved_by = None
                row.approved_at = None
                row.rejected_reason = (reason or "").strip() or "Rejected by reviewer"

            row.updated_at = dt.datetime.now(dt.UTC)
            session.commit()
            session.refresh(row)
            return _to_dto(row)
