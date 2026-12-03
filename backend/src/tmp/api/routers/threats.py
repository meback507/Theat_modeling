"""Threat register, review lifecycle, comments, bulk actions, and requirements routes.

Mirrors docs/spec/08-API-SPEC.md section 6.
Requirements: FR-R-1, FR-R-2, FR-R-6, FR-A-3, FR-A-5.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import CurrentPrincipal, RuntimeDep, require_roles
from tmp.api.schemas.review import (
    CommentCreateRequest,
    CommentListResponse,
    CommentResponse,
    PastaWorkflowResponse,
    RequirementCreateRequest,
    RequirementListResponse,
    RequirementPatchRequest,
    RequirementResponse,
    RiskAcceptRequest,
    ThreatAttackTreeResponse,
    ThreatBulkRequest,
    ThreatBulkResponse,
    ThreatDetailResponse,
    ThreatListResponse,
    ThreatPatchRequest,
    ThreatSummaryResponse,
    ThreatTestCaseListResponse,
    ThreatTestCaseResponse,
)
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import Layer, Role, Severity, ThreatState, VerificationState
from tmp.core.model.risk import RiskOverrideInput

router = APIRouter(tags=["threats"])

WriterPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD, Role.ANALYST)),
]
SecurityLeadPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.SECURITY_LEAD)),
]


@router.get("/versions/{version_id}/threats", response_model=ThreatListResponse)
def list_version_threats(
    version_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    filter_state: Annotated[ThreatState | None, Query(alias="filter[state]")] = None,
    filter_risk: Annotated[Severity | None, Query(alias="filter[risk]")] = None,
    filter_layer: Annotated[Layer | None, Query(alias="filter[layer]")] = None,
    filter_tag: Annotated[str | None, Query(alias="filter[tag]")] = None,
    filter_verification: Annotated[
        VerificationState | None, Query(alias="filter[verification]")
    ] = None,
    filter_assignee: Annotated[uuid.UUID | None, Query(alias="filter[assignee]")] = None,
    state: ThreatState | None = None,
    risk: Severity | None = None,
    layer: Layer | None = None,
    tag: str | None = None,
    verification: VerificationState | None = None,
    assignee: uuid.UUID | None = None,
    sort: str = "-risk_score",
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> ThreatListResponse:
    """List filtered, sorted, paginated threat register items for a model version."""
    page = runtime.review_service.list_version_threats(
        tenant_id=principal.tenant_id,
        version_id=version_id,
        state=filter_state or state,
        risk=filter_risk or risk,
        layer=filter_layer or layer,
        tag=filter_tag or tag,
        verification=filter_verification or verification,
        assignee=filter_assignee or assignee,
        sort=sort,
        cursor=cursor,
        limit=limit,
    )
    return ThreatListResponse(
        items=[ThreatSummaryResponse.model_validate(item.model_dump()) for item in page.items],
        next_cursor=page.next_cursor,
        total=page.total,
    )


@router.post("/threats/bulk", response_model=ThreatBulkResponse)
@audited(action="threat.bulk_updated", target_kind="threat")
def bulk_update_threats(
    request: Request,
    body: ThreatBulkRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> ThreatBulkResponse:
    """Apply bulk state change, assignment, or due_date atomically across threats (FR-R-2)."""
    res = runtime.review_service.bulk_update_threats(
        tenant_id=principal.tenant_id,
        threat_ids=body.ids,
        action=body.action,
        value=body.value,
        reason=body.reason,
        expires_on=body.expires_on,
        actor_user_id=principal.user_id,
        actor_role=principal.role,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=res.updated_ids[0] if res.updated_ids else None,
        summary={"action": res.action, "count": res.updated_count},
    )
    return ThreatBulkResponse.model_validate(res.model_dump())


@router.get("/threats/{threat_id}", response_model=ThreatDetailResponse)
def get_threat_detail(
    threat_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> ThreatDetailResponse:
    """Return threat dossier: scenario, risk, evidence, facts, controls, reqs, tests, comments."""
    dto = runtime.review_service.get_threat_detail(
        tenant_id=principal.tenant_id,
        threat_id=threat_id,
    )
    return ThreatDetailResponse.model_validate(dto.model_dump())


@router.patch("/threats/{threat_id}", response_model=ThreatSummaryResponse)
@audited(action="threat.updated", target_kind="threat")
def patch_threat(
    request: Request,
    threat_id: uuid.UUID,
    body: ThreatPatchRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> ThreatSummaryResponse:
    """Transition threat state, update assignee/due date, or apply audited risk override."""
    override_in = (
        RiskOverrideInput(
            likelihood=body.risk_override.likelihood,
            impact=body.risk_override.impact,
            factors=body.risk_override.factors,
            reason=body.risk_override.reason,
        )
        if body.risk_override is not None
        else None
    )
    dto = runtime.review_service.patch_threat(
        tenant_id=principal.tenant_id,
        threat_id=threat_id,
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        state=body.state,
        reason=body.reason,
        expires_on=body.expires_on,
        assignee=body.assignee,
        clear_assignee=body.clear_assignee,
        due_date=body.due_date,
        risk_override=override_in,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.id,
        summary={
            "state": dto.state.value,
            "assignee": str(dto.assignee) if dto.assignee else None,
            "risk_override": body.risk_override is not None,
        },
    )
    return ThreatSummaryResponse.model_validate(dto.model_dump())


@router.post("/threats/{threat_id}/risk-accept", response_model=ThreatSummaryResponse)
@audited(action="threat.risk_accepted", target_kind="threat")
def accept_threat_risk(
    request: Request,
    threat_id: uuid.UUID,
    body: RiskAcceptRequest,
    principal: SecurityLeadPrincipal,
    runtime: RuntimeDep,
) -> ThreatSummaryResponse:
    """Accept threat risk with owner and expiry (`security_lead` role only, FR-R-1)."""
    dto = runtime.review_service.patch_threat(
        tenant_id=principal.tenant_id,
        threat_id=threat_id,
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        state=ThreatState.RISK_ACCEPTED,
        reason=body.reason,
        expires_on=body.expires_on,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.id,
        summary={
            "state": dto.state.value,
            "expires_on": body.expires_on.isoformat(),
            "reason": body.reason.strip(),
        },
    )
    return ThreatSummaryResponse.model_validate(dto.model_dump())


@router.get("/threats/{threat_id}/comments", response_model=CommentListResponse)
def list_threat_comments(
    threat_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> CommentListResponse:
    """List review comments attached to a threat (FR-R-2)."""
    items = runtime.review_service.list_comments(
        tenant_id=principal.tenant_id,
        threat_id=threat_id,
    )
    return CommentListResponse(
        items=[CommentResponse.model_validate(c.model_dump()) for c in items]
    )


@router.post("/threats/{threat_id}/comments", response_model=CommentResponse, status_code=201)
@audited(action="threat.commented", target_kind="threat")
def post_threat_comment(
    request: Request,
    threat_id: uuid.UUID,
    body: CommentCreateRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> CommentResponse:
    """Post a review comment on a threat and record resolved @mentions (FR-R-2)."""
    dto = runtime.review_service.add_comment(
        tenant_id=principal.tenant_id,
        threat_id=threat_id,
        author_id=principal.user_id,
        body=body.body,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=threat_id,
        summary={"comment_id": str(dto.id), "mentions": [str(m) for m in dto.mentions]},
    )
    return CommentResponse.model_validate(dto.model_dump())


@router.get("/threats/{threat_id}/tests", response_model=ThreatTestCaseListResponse)
def list_threat_tests(
    threat_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> ThreatTestCaseListResponse:
    """List verification test cases attached to a threat (`08-API-SPEC.md` §6)."""
    items = runtime.review_service.list_threat_test_cases(
        tenant_id=principal.tenant_id,
        threat_id=threat_id,
    )
    return ThreatTestCaseListResponse(
        items=[ThreatTestCaseResponse.model_validate(tc.model_dump()) for tc in items]
    )


@router.get("/projects/{project_id}/requirements", response_model=RequirementListResponse)
def list_project_requirements(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> RequirementListResponse:
    """List tracked security requirements for a project (FR-R-6)."""
    items = runtime.review_service.list_project_requirements(
        tenant_id=principal.tenant_id,
        project_id=project_id,
    )
    return RequirementListResponse(
        items=[RequirementResponse.model_validate(r.model_dump()) for r in items]
    )


@router.post(
    "/projects/{project_id}/requirements",
    response_model=RequirementResponse,
    status_code=201,
)
@audited(action="requirement.created", target_kind="requirement")
def create_project_requirement(
    request: Request,
    project_id: uuid.UUID,
    body: RequirementCreateRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> RequirementResponse:
    """Create a tracked security requirement mapped to an optional threat and standard (FR-R-6)."""
    dto = runtime.review_service.create_project_requirement(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        threat_id=body.threat_id,
        title=body.title,
        body=body.body,
        standard_ref=body.standard_ref,
        owner=body.owner,
        due_date=body.due_date,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.id,
        summary={"project_id": str(project_id), "status": dto.status},
    )
    return RequirementResponse.model_validate(dto.model_dump())


@router.patch("/projects/{project_id}/requirements", response_model=RequirementResponse)
@audited(action="requirement.updated", target_kind="requirement")
def patch_project_requirement(
    request: Request,
    project_id: uuid.UUID,
    body: RequirementPatchRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> RequirementResponse:
    """Update status, owner, due_date, or details on a project security requirement (FR-R-6)."""
    dto = runtime.review_service.update_project_requirement(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        requirement_id=body.requirement_id,
        title=body.title,
        body=body.body,
        standard_ref=body.standard_ref,
        status=body.status,
        owner=body.owner,
        due_date=body.due_date,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.id,
        summary={"project_id": str(project_id), "status": dto.status},
    )
    return RequirementResponse.model_validate(dto.model_dump())


@router.get("/threats/{threat_id}/attack-tree", response_model=ThreatAttackTreeResponse)
def get_threat_attack_tree(
    threat_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> ThreatAttackTreeResponse:
    """Return an evidence-grounded AND/OR attack tree for a selected threat (FR-T-11)."""
    dto = runtime.review_service.get_threat_attack_tree(
        tenant_id=principal.tenant_id,
        threat_id=threat_id,
    )
    return ThreatAttackTreeResponse.model_validate(dto.model_dump())


@router.get("/versions/{version_id}/pasta", response_model=PastaWorkflowResponse)
def get_version_pasta_workflow(
    version_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> PastaWorkflowResponse:
    """Return PASTA Stages 1-7 workflow organization for a model version (FR-T-12)."""
    plan = runtime.review_service.get_pasta_workflow(
        tenant_id=principal.tenant_id,
        version_id=version_id,
    )
    return PastaWorkflowResponse.model_validate(plan.model_dump())
