"""IT Estate API endpoints (`/api/v1/estate/*`, FR-IT-1, FR-IT-3, FR-IT-6, FR-IT-7)."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import CurrentPrincipal, RuntimeDep, require_roles
from tmp.api.schemas.estate import (
    EstateCatalogResponse,
    EstateProjectCreateRequest,
    EstateProjectListResponse,
    EstateProjectResponse,
)
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import Role

router = APIRouter(prefix="/estate", tags=["estate"])

WriterPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD, Role.ANALYST)),
]


@router.get("/catalog", response_model=EstateCatalogResponse)
def get_estate_catalog(
    _principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> EstateCatalogResponse:
    dto = runtime.estate_service.get_catalog()
    return EstateCatalogResponse(**dto.model_dump())


@router.get("/projects", response_model=EstateProjectListResponse)
def list_estate_projects(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    include_archived: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = None,
) -> EstateProjectListResponse:
    page = runtime.estate_service.list_estate_projects(
        tenant_id=principal.tenant_id,
        include_archived=include_archived,
        limit=limit,
        cursor=cursor,
    )
    return EstateProjectListResponse(
        items=[EstateProjectResponse(**item.model_dump()) for item in page.items],
        next_cursor=page.next_cursor,
        total=page.total,
        opaque_app_notice=page.opaque_app_notice,
    )


@router.post("/projects", response_model=EstateProjectResponse, status_code=201)
@audited(action="estate.project.created", target_kind="project")
def create_estate_project(
    request: Request,
    payload: EstateProjectCreateRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
    response: Response,
) -> EstateProjectResponse:
    dto = runtime.estate_service.create_estate_project(
        tenant_id=principal.tenant_id,
        created_by=principal.user_id,
        creator_role=principal.role,
        name=payload.name,
        purpose=payload.purpose,
        scope=payload.scope,
        exposure=payload.exposure,
        threat_actors=payload.threat_actors,
        compliance=payload.compliance,
        taxonomies=payload.taxonomies,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.id,
        summary={"kind": "estate", "environment_type": dto.estate_scope.environment_type},
    )
    response.headers["ETag"] = dto.etag
    return EstateProjectResponse(**dto.model_dump())


@router.get("/projects/{project_id}", response_model=EstateProjectResponse)
def get_estate_project(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    response: Response,
) -> EstateProjectResponse:
    dto = runtime.estate_service.get_estate_project(
        tenant_id=principal.tenant_id,
        project_id=project_id,
    )
    response.headers["ETag"] = dto.etag
    return EstateProjectResponse(**dto.model_dump())
