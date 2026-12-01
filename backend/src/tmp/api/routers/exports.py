"""Export generation, job status, and audited file download routes (08-API-SPEC.md §7).

Requirements: FR-O-1, FR-O-9, FR-A-3, FR-A-5.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Request, Response

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import CurrentPrincipal, RuntimeDep, require_roles
from tmp.api.schemas.outputs import (
    ExportCreateRequest,
    ExportCreateResponse,
    ExportStatusResponse,
)
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import Role

router = APIRouter(tags=["exports"])

WriterPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD, Role.ANALYST)),
]
AutomationPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD, Role.ANALYST, Role.CI_CLIENT)),
]


@router.post("/versions/{version_id}/exports", response_model=ExportCreateResponse, status_code=202)
@audited(action="export.created", target_kind="export")
def create_version_export(
    request: Request,
    version_id: uuid.UUID,
    body: ExportCreateRequest,
    principal: AutomationPrincipal,
    runtime: RuntimeDep,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> ExportCreateResponse:
    """Render and queue/complete a versioned threat register export (FR-O-1, FR-O-9)."""
    dto = runtime.outputs_service.create_export(
        tenant_id=principal.tenant_id,
        version_id=version_id,
        fmt=body.format,
        options=body.options,
        idempotency_key=idempotency_key,
        actor_user_id=principal.user_id,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.job_id,
        summary={"version_id": str(version_id), "format": dto.format},
    )
    return ExportCreateResponse.model_validate(dto.model_dump())


@router.get("/exports/{export_id}", response_model=ExportStatusResponse)
def get_export_status(
    export_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> ExportStatusResponse:
    """Return export generation status and download link (`08-API-SPEC.md` §7)."""
    dto = runtime.outputs_service.get_export(
        tenant_id=principal.tenant_id,
        export_id=export_id,
    )
    return ExportStatusResponse.model_validate(dto.model_dump())


@router.get("/exports/{export_id}/download")
def download_export(
    export_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> Response:
    """Serve the generated export file and write an audit log entry (`08-API-SPEC.md` §7)."""
    dl = runtime.outputs_service.download_export(
        tenant_id=principal.tenant_id,
        export_id=export_id,
    )
    runtime.audit_service.record(
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        action="export.downloaded",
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
