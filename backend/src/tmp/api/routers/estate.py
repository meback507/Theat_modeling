"""IT Estate API endpoints (`/api/v1/estate/*`, FR-IT-1..FR-IT-3, FR-IT-6, FR-IT-7)."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Body, Depends, Query, Request, Response
from starlette.datastructures import UploadFile as StarletteUploadFile

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import CurrentPrincipal, RuntimeDep, require_roles
from tmp.api.schemas.estate import (
    EstateAppLinkRequest,
    EstateAppLinkResponse,
    EstateAttackPathsResponse,
    EstateCatalogResponse,
    EstateCoverageMapResponse,
    EstateExportCreateRequest,
    EstateExportResponse,
    EstateGraphResponse,
    EstateProjectCreateRequest,
    EstateProjectListResponse,
    EstateProjectResponse,
    EstateRunRequest,
    EstateRunResponse,
    EstateSourceListResponse,
    EstateSourceResponse,
    EstateThreatListResponse,
)
from tmp.core.common.exceptions import RateLimitedError, ValidationError
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import Role
from tmp.estate.catalog import PROVENANCE_ORIGINS, ProvenanceOrigin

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


@router.get("/projects/{project_id}/sources", response_model=EstateSourceListResponse)
def list_estate_sources(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> EstateSourceListResponse:
    items = runtime.estate_service.list_estate_sources(
        tenant_id=principal.tenant_id,
        project_id=project_id,
    )
    return EstateSourceListResponse(
        items=[EstateSourceResponse(**item.model_dump()) for item in items]
    )


@router.post("/projects/{project_id}/sources", response_model=EstateSourceResponse, status_code=201)
@audited(action="estate.source.registered", target_kind="input")
async def register_estate_source(
    request: Request,
    project_id: uuid.UUID,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> EstateSourceResponse:
    rate_key = f"upload:{principal.tenant_id}:{principal.user_id}"
    rate = runtime.upload_limiter.check(rate_key)
    if not rate.allowed:
        raise RateLimitedError(
            "Too many input upload requests. Try again later.",
            retry_after=rate.retry_after,
        )

    form = await request.form()
    source_kind_raw = form.get("source_kind")
    origin_raw = form.get("origin")
    uploaded = form.get("file")
    if not isinstance(source_kind_raw, str) or not source_kind_raw.strip():
        raise ValidationError("Form field 'source_kind' is required")
    if not isinstance(uploaded, StarletteUploadFile):
        raise ValidationError("Multipart file field 'file' is required")

    origin: ProvenanceOrigin | None = None
    if isinstance(origin_raw, str) and origin_raw.strip():
        clean_origin = origin_raw.strip().lower()
        if clean_origin not in PROVENANCE_ORIGINS:
            raise ValidationError("Origin must be 'design' or 'observed'")
        origin = "design" if clean_origin == "design" else "observed"

    raw_bytes = await uploaded.read()
    created = runtime.estate_service.register_estate_source(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        source_kind=source_kind_raw.strip(),
        filename=uploaded.filename or "estate-source.dat",
        content=raw_bytes,
        created_by=principal.user_id,
        origin=origin,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=created.id,
        summary={"source_kind": created.source_kind, "origin": created.origin},
    )
    return EstateSourceResponse(**created.model_dump())


@router.post("/projects/{project_id}/runs", response_model=EstateRunResponse, status_code=201)
@audited(action="estate.run.completed", target_kind="run")
def run_estate_analysis(
    request: Request,
    project_id: uuid.UUID,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
    payload: Annotated[EstateRunRequest | None, Body()] = None,
) -> EstateRunResponse:
    result = runtime.estate_service.run_estate_analysis(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        triggered_by=principal.user_id,
        label=payload.label if payload is not None else None,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=result.run_id,
        summary={
            "version_id": str(result.version_id),
            "nodes": result.nodes_count,
            "conflicts": len(result.conflicts),
        },
    )
    return EstateRunResponse(**result.model_dump())


@router.get("/projects/{project_id}/paths", response_model=EstateAttackPathsResponse)
def list_estate_attack_paths(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    version_id: uuid.UUID | None = None,
    max_depth: int = Query(default=8, ge=1, le=16),
    limit: int = Query(default=50, ge=1, le=200),
) -> EstateAttackPathsResponse:
    dto = runtime.estate_service.list_attack_paths(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        version_id=version_id,
        max_depth=max_depth,
        limit=limit,
    )
    return EstateAttackPathsResponse(**dto.model_dump())


@router.get("/projects/{project_id}/graph", response_model=EstateGraphResponse)
def get_estate_graph(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    version_id: uuid.UUID | None = None,
) -> EstateGraphResponse:
    dto = runtime.estate_service.get_estate_graph(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        version_id=version_id,
    )
    return EstateGraphResponse(**dto.model_dump())


@router.get("/projects/{project_id}/threats", response_model=EstateThreatListResponse)
def list_estate_threats(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    version_id: uuid.UUID | None = None,
) -> EstateThreatListResponse:
    dto = runtime.estate_service.list_estate_threats(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        version_id=version_id,
    )
    return EstateThreatListResponse(**dto.model_dump())


@router.get("/projects/{project_id}/coverage-map", response_model=EstateCoverageMapResponse)
def get_estate_coverage_map(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    version_id: uuid.UUID | None = None,
) -> EstateCoverageMapResponse:
    dto = runtime.estate_service.get_coverage_map(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        version_id=version_id,
    )
    return EstateCoverageMapResponse(**dto.model_dump())


@router.post("/projects/{project_id}/exports", response_model=EstateExportResponse, status_code=201)
@audited(action="estate.export.created", target_kind="export")
def create_estate_export(
    request: Request,
    project_id: uuid.UUID,
    payload: EstateExportCreateRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> EstateExportResponse:
    dto = runtime.estate_service.create_export(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        fmt=payload.format,
        version_id=payload.version_id,
        actor_user_id=principal.user_id,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.export_id,
        summary={
            "project_id": str(dto.project_id),
            "version_id": str(dto.version_id),
            "format": dto.format,
        },
    )
    return EstateExportResponse(**dto.model_dump())


@router.get("/projects/{project_id}/exports/{export_id}/download")
def download_estate_export(
    project_id: uuid.UUID,
    export_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> Response:
    dl = runtime.estate_service.download_export(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        export_id=export_id,
    )
    runtime.audit_service.record(
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        action="estate.export.downloaded",
        target_kind="export",
        target_id=dl.export_id,
        summary={
            "project_id": str(dl.project_id),
            "version_id": str(dl.version_id),
            "format": dl.format,
        },
    )
    return Response(
        content=dl.content,
        media_type=dl.media_type,
        headers={"Content-Disposition": f'attachment; filename="{dl.filename}"'},
    )


@router.put(
    "/projects/{estate_project_id}/app-links/{app_project_id}",
    response_model=EstateAppLinkResponse,
)
@audited(action="estate.app_link.updated", target_kind="project")
def link_application_to_estate(
    request: Request,
    estate_project_id: uuid.UUID,
    app_project_id: uuid.UUID,
    payload: EstateAppLinkRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> EstateAppLinkResponse:
    dto = runtime.estate_service.link_application_to_estate(
        tenant_id=principal.tenant_id,
        estate_project_id=estate_project_id,
        app_project_id=app_project_id,
        estate_node_key=payload.estate_node_key,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=app_project_id,
        summary={
            "estate_project_id": str(estate_project_id),
            "estate_node_key": dto.estate_node_key,
        },
    )
    return EstateAppLinkResponse(**dto.model_dump())


@router.get("/app-links/{app_project_id}", response_model=EstateAppLinkResponse)
def get_application_estate_link(
    app_project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> EstateAppLinkResponse:
    dto = runtime.estate_service.get_application_estate_link(
        tenant_id=principal.tenant_id,
        app_project_id=app_project_id,
    )
    return EstateAppLinkResponse(**dto.model_dump())


@router.delete("/app-links/{app_project_id}", response_model=EstateAppLinkResponse)
@audited(action="estate.app_link.deleted", target_kind="project")
def unlink_application_from_estate(
    request: Request,
    app_project_id: uuid.UUID,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> EstateAppLinkResponse:
    dto = runtime.estate_service.unlink_application_from_estate(
        tenant_id=principal.tenant_id,
        app_project_id=app_project_id,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=app_project_id,
        summary={"linked": False},
    )
    return EstateAppLinkResponse(**dto.model_dump())
