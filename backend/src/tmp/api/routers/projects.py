"""Project, member, input registry, completeness, business rules, questions, assumptions endpoints.

Requirements: FR-P-1, FR-P-2, FR-P-3, FR-P-4, FR-P-5, FR-P-6, FR-P-8, FR-A-3, FR-A-5.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from starlette.datastructures import UploadFile as StarletteUploadFile

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import CurrentPrincipal, RuntimeDep, require_roles
from tmp.api.schemas.projects import (
    AssumptionResponse,
    AssumptionsListResponse,
    BusinessRulesPutRequest,
    BusinessRulesResponse,
    CompletenessResponse,
    GapQuestionAnswerRequest,
    GapQuestionResponse,
    GapQuestionsListResponse,
    InputListResponse,
    InputRepoRegisterRequest,
    InputResponse,
    ProjectCreateRequest,
    ProjectListResponse,
    ProjectMemberResponse,
    ProjectMembersPutRequest,
    ProjectMembersResponse,
    ProjectResponse,
    ProjectUpdateRequest,
)
from tmp.core.common.exceptions import RateLimitedError, ValidationError
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import Role

router = APIRouter(prefix="/projects", tags=["projects"])

WriterPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD, Role.ANALYST)),
]
AutomationPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD, Role.ANALYST, Role.CI_CLIENT)),
]
LeadPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD)),
]


def _to_project_response(dto: Any) -> ProjectResponse:
    return ProjectResponse(**dto.model_dump())


@router.get("", response_model=ProjectListResponse)
def list_projects(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    include_archived: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = None,
) -> ProjectListResponse:
    """List projects in the caller's tenant with optional archived filter (FR-P-1)."""
    page = runtime.project_service.list_projects(
        tenant_id=principal.tenant_id,
        include_archived=include_archived,
        limit=limit,
        cursor=cursor,
    )
    return ProjectListResponse(
        items=[_to_project_response(item) for item in page.items],
        next_cursor=page.next_cursor,
        total=page.total,
    )


@router.post("", response_model=ProjectResponse, status_code=201)
@audited(action="project.created", target_kind="project")
def create_project(
    request: Request,
    response: Response,
    body: ProjectCreateRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> ProjectResponse:
    """Create a project and return missing mandatory input checklist (FR-P-1, FR-P-2)."""
    created = runtime.project_service.create_project(
        tenant_id=principal.tenant_id,
        created_by=principal.user_id,
        creator_role=principal.role,
        kind=body.kind,
        name=body.name,
        purpose=body.purpose,
        scope=body.scope,
        approach=body.approach,
        exposure=body.exposure,
        data_sensitivity=body.data_sensitivity,
        threat_actors=body.threat_actors,
        compliance=body.compliance,
        methodology=body.methodology,
        taxonomies=body.taxonomies,
        risk_method=body.risk_method,
        business_rules=body.business_rules,
    )
    response.headers["ETag"] = created.etag
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=created.id,
        summary={"name": created.name, "kind": created.kind, "approach": created.approach},
    )
    return _to_project_response(created)


@router.get("/{project_id}", response_model=ProjectResponse)
def get_project(
    project_id: uuid.UUID,
    response: Response,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> ProjectResponse:
    """Read a project by ID within the current tenant (FR-P-1)."""
    proj = runtime.project_service.get_project(tenant_id=principal.tenant_id, project_id=project_id)
    response.headers["ETag"] = proj.etag
    return _to_project_response(proj)


@router.patch("/{project_id}", response_model=ProjectResponse)
@audited(action="project.updated", target_kind="project")
def update_project(
    request: Request,
    response: Response,
    project_id: uuid.UUID,
    body: ProjectUpdateRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
    if_match: str | None = Header(default=None, alias="If-Match"),
) -> ProjectResponse:
    """Update project metadata with ETag concurrency verification (FR-P-1)."""
    updates = body.model_dump(exclude_unset=True)
    updated, summary = runtime.project_service.update_project(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        updates=updates,
        if_match=if_match,
    )
    response.headers["ETag"] = updated.etag
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=updated.id,
        summary=summary,
    )
    return _to_project_response(updated)


@router.delete("/{project_id}", status_code=204)
@audited(action="project.archived", target_kind="project")
def archive_project(
    request: Request,
    project_id: uuid.UUID,
    principal: LeadPrincipal,
    runtime: RuntimeDep,
) -> Response:
    """Archive a project (FR-P-1)."""
    archived = runtime.project_service.archive_project(
        tenant_id=principal.tenant_id, project_id=project_id
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=archived.id,
        summary={"name": archived.name, "archived": True},
    )
    return Response(status_code=204)


@router.get("/{project_id}/members", response_model=ProjectMembersResponse)
def list_project_members(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> ProjectMembersResponse:
    """List roles assigned per project."""
    members = runtime.project_service.get_members(
        tenant_id=principal.tenant_id, project_id=project_id
    )
    return ProjectMembersResponse(items=[ProjectMemberResponse(**m.model_dump()) for m in members])


@router.put("/{project_id}/members", response_model=ProjectMembersResponse)
@audited(action="project.members_updated", target_kind="project")
def put_project_members(
    request: Request,
    project_id: uuid.UUID,
    body: ProjectMembersPutRequest,
    principal: LeadPrincipal,
    runtime: RuntimeDep,
) -> ProjectMembersResponse:
    """Replace project member roles within the tenant."""
    updated = runtime.project_service.replace_members(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        members=[(m.user_id, m.role) for m in body.members],
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=project_id,
        summary={"member_count": len(updated)},
    )
    return ProjectMembersResponse(items=[ProjectMemberResponse(**m.model_dump()) for m in updated])


@router.get("/{project_id}/completeness", response_model=CompletenessResponse)
def get_project_completeness(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> CompletenessResponse:
    """Return input readiness and 9-layer completeness matrix (FR-P-2, FR-P-5)."""
    comp = runtime.project_service.get_completeness(
        tenant_id=principal.tenant_id, project_id=project_id
    )
    return CompletenessResponse(**comp.model_dump())


@router.post(
    "/{project_id}/inputs",
    response_model=InputResponse,
    status_code=201,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": InputRepoRegisterRequest.model_json_schema(),
                },
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["kind", "file"],
                        "properties": {
                            "kind": {"type": "string"},
                            "approach": {"type": "string"},
                            "file": {"type": "string", "format": "binary"},
                        },
                    }
                },
            },
        }
    },
)
@audited(action="input.registered", target_kind="input")
async def create_project_input(
    request: Request,
    project_id: uuid.UUID,
    principal: AutomationPrincipal,
    runtime: RuntimeDep,
) -> InputResponse:
    """Upload a multipart input file or register a repository descriptor (FR-P-3)."""
    rate_key = f"upload:{principal.tenant_id}:{principal.user_id}"
    rate = runtime.upload_limiter.check(rate_key)
    if not rate.allowed:
        raise RateLimitedError(
            "Too many input upload requests. Try again later.",
            retry_after=rate.retry_after,
        )

    content_type = request.headers.get("content-type", "").lower()
    if "multipart/form-data" in content_type:
        form = await request.form()
        kind_raw = form.get("kind")
        approach_raw = form.get("approach")
        uploaded = form.get("file")
        if not isinstance(kind_raw, str) or not kind_raw.strip():
            raise ValidationError("Form field 'kind' is required")
        if not isinstance(uploaded, StarletteUploadFile):
            raise ValidationError("Multipart file field 'file' is required")
        raw_bytes = await uploaded.read()
        created = runtime.project_service.register_file_input(
            tenant_id=principal.tenant_id,
            project_id=project_id,
            kind=kind_raw.strip(),
            approach=approach_raw.strip() if isinstance(approach_raw, str) else None,
            filename=uploaded.filename or "upload.bin",
            content_type=uploaded.content_type,
            content=raw_bytes,
            created_by=principal.user_id,
        )
    else:
        try:
            payload = await request.json()
        except Exception as exc:
            raise ValidationError("Expected JSON body or multipart/form-data") from exc
        body = InputRepoRegisterRequest.model_validate(payload)
        created = runtime.project_service.register_repo_input(
            tenant_id=principal.tenant_id,
            project_id=project_id,
            url=body.url,
            ref=body.ref,
            token_ref=body.token_ref,
            approach=body.approach,
            created_by=principal.user_id,
        )

    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=created.id,
        summary={
            "kind": created.kind,
            "sha256": created.sha256,
            "deduplicated": created.deduplicated,
        },
    )
    return InputResponse(**created.model_dump())


@router.get("/{project_id}/inputs", response_model=InputListResponse)
def list_project_inputs(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> InputListResponse:
    """List content-addressed inputs registered on a project (FR-P-3)."""
    rows = runtime.project_service.list_inputs(tenant_id=principal.tenant_id, project_id=project_id)
    return InputListResponse(items=[InputResponse(**r.model_dump()) for r in rows])


@router.delete("/{project_id}/inputs/{input_id}", status_code=204)
@audited(action="input.deleted", target_kind="input")
def delete_project_input(
    request: Request,
    project_id: uuid.UUID,
    input_id: uuid.UUID,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> Response:
    """Remove an input from a project and garbage-collect unreferenced blobs (FR-P-3)."""
    summary = runtime.project_service.delete_input(
        tenant_id=principal.tenant_id, project_id=project_id, input_id=input_id
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=input_id,
        summary=summary,
    )
    return Response(status_code=204)


@router.get("/{project_id}/business-rules", response_model=BusinessRulesResponse)
def get_business_rules(
    project_id: uuid.UUID,
    response: Response,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> BusinessRulesResponse:
    """Read project business invariants (FR-P-4)."""
    rules, etag = runtime.project_service.get_business_rules(
        tenant_id=principal.tenant_id, project_id=project_id
    )
    response.headers["ETag"] = etag
    return BusinessRulesResponse(rules=rules, etag=etag)


@router.put("/{project_id}/business-rules", response_model=BusinessRulesResponse)
@audited(action="project.business_rules_updated", target_kind="project")
def put_business_rules(
    request: Request,
    response: Response,
    project_id: uuid.UUID,
    body: BusinessRulesPutRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
    if_match: str | None = Header(default=None, alias="If-Match"),
) -> BusinessRulesResponse:
    """Replace project business invariants (up to 20 items) (FR-P-4)."""
    rules, etag = runtime.project_service.put_business_rules(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        rules=body.rules,
        if_match=if_match,
    )
    response.headers["ETag"] = etag
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=project_id,
        summary={"rule_count": len(rules)},
    )
    return BusinessRulesResponse(rules=rules, etag=etag)


@router.get("/{project_id}/questions", response_model=GapQuestionsListResponse)
def list_questions(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    status: str = Query(default="open"),
) -> GapQuestionsListResponse:
    """List open or answered gap questions for a project (FR-P-6)."""
    items = runtime.project_service.list_questions(
        tenant_id=principal.tenant_id, project_id=project_id, status=status
    )
    return GapQuestionsListResponse(items=[GapQuestionResponse(**q.model_dump()) for q in items])


@router.post("/{project_id}/questions/{question_id}/answer", response_model=GapQuestionResponse)
@audited(action="question.answered", target_kind="gap_question")
def answer_question(
    request: Request,
    project_id: uuid.UUID,
    question_id: uuid.UUID,
    body: GapQuestionAnswerRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> GapQuestionResponse:
    """Store user's answer to a gap question as a locked human-sourced fact (FR-P-6)."""
    answered = runtime.project_service.answer_question(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        question_id=question_id,
        answer=body.answer,
        actor_user_id=principal.user_id,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=answered.id,
        summary={"fact_id": str(answered.fact_id), "key": answered.maps_to_fact_key},
    )
    return GapQuestionResponse(**answered.model_dump())


@router.get("/{project_id}/assumptions", response_model=AssumptionsListResponse)
def list_assumptions(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    version_id: uuid.UUID | None = None,
) -> AssumptionsListResponse:
    """List inferred assumptions in the project's assumption register (FR-P-8)."""
    rows = runtime.project_service.list_assumptions(
        tenant_id=principal.tenant_id, project_id=project_id, version_id=version_id
    )
    return AssumptionsListResponse(items=[AssumptionResponse(**a.model_dump()) for a in rows])


@router.post(
    "/{project_id}/assumptions/{assumption_id}/confirm",
    response_model=AssumptionResponse,
)
@audited(action="assumption.confirmed", target_kind="assumption")
def confirm_assumption(
    request: Request,
    project_id: uuid.UUID,
    assumption_id: uuid.UUID,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> AssumptionResponse:
    """Confirm an assumption and promote its backing fact to human-locked (FR-P-8)."""
    confirmed = runtime.project_service.confirm_assumption(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        assumption_id=assumption_id,
        actor_user_id=principal.user_id,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=confirmed.id,
        summary={"fact_id": str(confirmed.fact_id), "key": confirmed.key},
    )
    return AssumptionResponse(**confirmed.model_dump())
