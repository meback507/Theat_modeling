"""KB sources, items search, dry-run import diff, rule packs & draft rules (`08-API-SPEC.md` §8).

Requirements: FR-K-1, FR-K-2, FR-K-4, FR-K-5, FR-C-14.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import CurrentPrincipal, RuntimeDep, require_roles
from tmp.api.schemas.kb import (
    DraftRuleListResponse,
    DraftRuleProposeRequest,
    DraftRuleResponse,
    DraftRuleReviewRequest,
    DraftRuleTestRequest,
    KBImportRequest,
    KBImportResponse,
    KBItemListResponse,
    KBItemResponse,
    KBRollbackRequest,
    KBSourceListResponse,
    KBSourceResponse,
    RulePackListResponse,
    RulePackPinRequest,
    RulePackPinResponse,
    RulePackResponse,
    SignedRulePackManifestResponse,
)
from tmp.core.common.exceptions import NotFoundError
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import Role

router = APIRouter(tags=["kb"])

AdminPrincipal = Annotated[Principal, Depends(require_roles(Role.ADMIN))]
RuleReviewerPrincipal = Annotated[Principal, Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD))]


def _require_rule_learning_enabled(runtime: RuntimeDep) -> None:
    if not runtime.settings.features.rule_learning:
        raise NotFoundError("Rule learning feature is not enabled")


@router.get("/kb/sources", response_model=KBSourceListResponse)
def list_kb_sources(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> KBSourceListResponse:
    """List imported knowledge base sources, versions, and licenses (FR-K-1, FR-K-4)."""
    _ = principal
    dtos = runtime.kb_service.list_sources()
    return KBSourceListResponse(
        items=[KBSourceResponse.model_validate(d.model_dump()) for d in dtos]
    )


@router.get("/kb/items", response_model=KBItemListResponse)
def search_kb_items(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    source: str | None = None,
    q: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
) -> KBItemListResponse:
    """Search indexed knowledge base codes and titles (`FR-K-1`)."""
    _ = principal
    dtos = runtime.kb_service.search_items(source=source, q=q, limit=limit)
    return KBItemListResponse(items=[KBItemResponse.model_validate(d.model_dump()) for d in dtos])


@router.get("/rules/packs", response_model=RulePackListResponse)
def list_rule_packs(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> RulePackListResponse:
    """Return active rule packs with versions and manifest hashes (`FR-K-2`)."""
    _ = principal
    dtos = runtime.kb_service.list_rule_packs()
    return RulePackListResponse(
        items=[RulePackResponse.model_validate(d.model_dump()) for d in dtos]
    )


@router.get("/rules/packs/signature", response_model=SignedRulePackManifestResponse)
def get_signed_rule_packs_signature(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> SignedRulePackManifestResponse:
    """Return HMAC-SHA256 signed rule-pack manifest envelope for verification (`FR-K-3`)."""
    _ = principal
    raw_secret = runtime.settings.auth.secret_key
    key = raw_secret.encode("utf-8") if raw_secret else runtime.auth_service.hmac_signing_key
    signed = runtime.kb_service.get_signed_rule_pack_manifest(hmac_key=key)
    return SignedRulePackManifestResponse.model_validate(signed.model_dump())


@router.get("/projects/{project_id}/rule-pack-pin", response_model=RulePackPinResponse)
def get_project_rule_pack_pin(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> RulePackPinResponse:
    """Read project rule-pack hash/version pinning configuration (`FR-K-3`)."""
    dto = runtime.project_service.get_rule_pack_pin(
        tenant_id=principal.tenant_id,
        project_id=project_id,
    )
    return RulePackPinResponse.model_validate(dto.model_dump())


@router.put("/projects/{project_id}/rule-pack-pin", response_model=RulePackPinResponse)
@audited(action="project.rule_pack_pin.updated", target_kind="project")
def update_project_rule_pack_pin(
    request: Request,
    project_id: uuid.UUID,
    body: RulePackPinRequest,
    principal: RuleReviewerPrincipal,
    runtime: RuntimeDep,
) -> RulePackPinResponse:
    """Set project rule-pack hash/version pin enforced before threat generation (`FR-K-3`)."""
    dto = runtime.project_service.set_rule_pack_pin(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        pinned_combined_hash=body.pinned_combined_hash,
        pinned_packs=body.pinned_packs,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=project_id,
        summary={
            "pinned_combined_hash": dto.pinned_combined_hash,
            "pinned_pack_count": len(dto.pinned_packs),
        },
    )
    return RulePackPinResponse.model_validate(dto.model_dump())


@router.post("/kb/import", response_model=KBImportResponse)
@audited(action="kb.imported", target_kind="kb")
def import_kb_update(
    request: Request,
    body: KBImportRequest,
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> KBImportResponse:
    """Preview KB update dry-run diff or apply changes reversibly (`FR-K-5`)."""
    report = runtime.kb_service.import_bundles(
        bundles=body.bundles,
        dry_run=body.dry_run,
        replace_source=body.replace_source,
        actor_user_id=principal.user_id,
    )
    if report.applied:
        set_audit_context(
            request,
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            target_id=report.revision_id,
            summary={
                "sources": [d.source_id for d in report.diffs],
                "applied": True,
                "dry_run": False,
            },
        )
    return KBImportResponse.model_validate(report.model_dump())


@router.post("/kb/import/rollback", response_model=KBImportResponse)
@audited(action="kb.rolled_back", target_kind="kb")
def rollback_kb_update(
    request: Request,
    body: KBRollbackRequest,
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> KBImportResponse:
    """Revert a previously applied KB update revision (`FR-K-5`)."""
    report = runtime.kb_service.rollback_import(revision_id=body.revision_id)
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=body.revision_id,
        summary={"sources": [d.source_id for d in report.diffs], "rolled_back": True},
    )
    return KBImportResponse.model_validate(report.model_dump())


@router.get(
    "/rules/drafts",
    response_model=DraftRuleListResponse,
    dependencies=[Depends(_require_rule_learning_enabled)],
)
def list_draft_rules(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    status: str | None = None,
    project_id: uuid.UUID | None = None,
) -> DraftRuleListResponse:
    """List learned draft/tested/approved rules for the current tenant (`FR-C-14`)."""
    dtos = runtime.rule_learning_service.list_drafts(
        tenant_id=principal.tenant_id,
        status=status,
        project_id=project_id,
    )
    return DraftRuleListResponse(
        items=[DraftRuleResponse.model_validate(d.model_dump()) for d in dtos]
    )


@router.post(
    "/rules/drafts/propose",
    response_model=DraftRuleResponse,
    status_code=201,
    dependencies=[Depends(_require_rule_learning_enabled)],
)
@audited(action="draft_rule.proposed", target_kind="draft_rule")
def propose_draft_rule(
    request: Request,
    body: DraftRuleProposeRequest,
    principal: RuleReviewerPrincipal,
    runtime: RuntimeDep,
) -> DraftRuleResponse:
    """Invoke P-RULE-PROPOSE to draft a candidate deterministic rule (`FR-C-14`)."""
    dto = runtime.rule_learning_service.propose_draft_rule(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
        project_id=body.project_id,
        fact_key=body.fact_key,
        evidence_excerpt=body.evidence_excerpt,
        evidence_ref=body.evidence_ref,
        provider=runtime.llm_provider_override,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.id,
        summary={"rule_id": dto.rule_id, "tests_passed": dto.tests_passed},
    )
    return DraftRuleResponse.model_validate(dto.model_dump())


@router.post(
    "/rules/drafts/{draft_id}/test",
    response_model=DraftRuleResponse,
    dependencies=[Depends(_require_rule_learning_enabled)],
)
@audited(action="draft_rule.tested", target_kind="draft_rule")
def test_draft_rule(
    request: Request,
    draft_id: uuid.UUID,
    body: DraftRuleTestRequest,
    principal: RuleReviewerPrincipal,
    runtime: RuntimeDep,
) -> DraftRuleResponse:
    """Run or re-run schema and positive/negative graph test snippets for a draft (`FR-C-14`)."""
    dto = runtime.rule_learning_service.run_draft_tests(
        tenant_id=principal.tenant_id,
        draft_id=draft_id,
        rule_yaml=body.rule_yaml,
        positive_cases=body.positive_cases,
        negative_cases=body.negative_cases,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.id,
        summary={"rule_id": dto.rule_id, "tests_passed": dto.tests_passed},
    )
    return DraftRuleResponse.model_validate(dto.model_dump())


@router.post(
    "/rules/drafts/{draft_id}/review",
    response_model=DraftRuleResponse,
    dependencies=[Depends(_require_rule_learning_enabled)],
)
@audited(action="draft_rule.reviewed", target_kind="draft_rule")
def review_draft_rule(
    request: Request,
    draft_id: uuid.UUID,
    body: DraftRuleReviewRequest,
    principal: RuleReviewerPrincipal,
    runtime: RuntimeDep,
) -> DraftRuleResponse:
    """Admin or Security Lead approves (after tests pass) or rejects a draft rule (`FR-C-14`)."""
    dto = runtime.rule_learning_service.review_draft(
        tenant_id=principal.tenant_id,
        draft_id=draft_id,
        approve=body.approve,
        actor_user_id=principal.user_id,
        reason=body.reason,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.id,
        summary={"rule_id": dto.rule_id, "status": dto.status, "approve": body.approve},
    )
    return DraftRuleResponse.model_validate(dto.model_dump())
