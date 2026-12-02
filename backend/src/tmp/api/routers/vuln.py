"""Vulnerability Context routes (`/api/v1/vuln/*`, feature-flagged, `08-API-SPEC.md` §9).

Requirements: FR-X-1, FR-X-2, FR-X-3, FR-I-4, FR-A-3, FR-A-5.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Query, Request
from starlette.datastructures import UploadFile as StarletteUploadFile

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import CurrentPrincipal, RuntimeDep, require_roles
from tmp.api.schemas.vuln import (
    VulnGroupDetailResponse,
    VulnGroupListResponse,
    VulnImportBatchResponse,
    VulnImportListResponse,
    VulnImportResponse,
)
from tmp.core.common.exceptions import NotFoundError, RateLimitedError, ValidationError
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import Role, Severity


def require_vuln_enabled(runtime: RuntimeDep) -> None:
    """Gate all `/api/v1/vuln/*` routes behind `features.vuln_context`."""
    if not runtime.settings.features.vuln_context:
        raise NotFoundError("Vulnerability Context feature is not enabled")


router = APIRouter(
    prefix="/vuln",
    tags=["vuln"],
    dependencies=[Depends(require_vuln_enabled)],
)

AutomationPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD, Role.ANALYST, Role.CI_CLIENT)),
]


@router.post(
    "/imports",
    response_model=VulnImportBatchResponse,
    status_code=202,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["files"],
                        "properties": {
                            "snapshot_id": {"type": "string", "format": "uuid"},
                            "tool": {"type": "string"},
                            "format": {"type": "string"},
                            "files": {
                                "type": "array",
                                "items": {"type": "string", "format": "binary"},
                            },
                        },
                    }
                }
            },
        }
    },
)
@audited(action="vuln.import.created", target_kind="vuln_import")
async def create_vuln_imports(
    request: Request,
    principal: AutomationPrincipal,
    runtime: RuntimeDep,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> VulnImportBatchResponse:
    """Upload one or more scanner/SBOM finding files for normalization & grouping (FR-X-1..3)."""
    rate_key = f"upload:{principal.tenant_id}:{principal.user_id}"
    rate = runtime.upload_limiter.check(rate_key)
    if not rate.allowed:
        raise RateLimitedError(
            "Too many upload requests. Try again later.",
            retry_after=rate.retry_after,
        )

    content_type = request.headers.get("content-type", "").lower()
    if "multipart/form-data" not in content_type:
        raise ValidationError("Expected multipart/form-data request with finding file(s)")

    form = await request.form()
    snap_raw = form.get("snapshot_id")
    snapshot_id: uuid.UUID | None = None
    if isinstance(snap_raw, str) and snap_raw.strip():
        try:
            snapshot_id = uuid.UUID(snap_raw.strip())
        except ValueError as exc:
            raise ValidationError("Invalid snapshot_id UUID") from exc

    tool_raw = form.get("tool")
    fmt_raw = form.get("format")
    tool_override = tool_raw.strip() if isinstance(tool_raw, str) and tool_raw.strip() else None
    format_hint = fmt_raw.strip() if isinstance(fmt_raw, str) and fmt_raw.strip() else None

    uploads: list[StarletteUploadFile] = []
    for field_name in ("files", "file"):
        for item in form.getlist(field_name):
            if isinstance(item, StarletteUploadFile):
                uploads.append(item)

    if not uploads:
        raise ValidationError("At least one multipart file field ('files' or 'file') is required")

    file_payloads: list[tuple[str, bytes]] = []
    for up in uploads:
        raw_bytes = await up.read()
        file_payloads.append((up.filename or "findings.json", raw_bytes))

    result = runtime.vuln_service.import_findings(
        tenant_id=principal.tenant_id,
        files=file_payloads,
        snapshot_id=snapshot_id,
        format_hint=format_hint,
        tool_override=tool_override,
        idempotency_key=idempotency_key,
        imported_by=principal.user_id,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=result.import_id,
        summary={
            "file_count": len(result.imports),
            "total_findings": result.total_findings,
            "total_groups": result.total_groups,
        },
    )
    return VulnImportBatchResponse.model_validate(result.model_dump())


@router.get("/imports", response_model=VulnImportListResponse)
def list_vuln_imports(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    snapshot_id: uuid.UUID | None = None,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> VulnImportListResponse:
    """List vulnerability finding imports within the current tenant (`08-API-SPEC.md` §9)."""
    page = runtime.vuln_service.list_imports(
        tenant_id=principal.tenant_id,
        snapshot_id=snapshot_id,
        cursor=cursor,
        limit=limit,
    )
    return VulnImportListResponse.model_validate(page.model_dump())


@router.get("/imports/{import_id}", response_model=VulnImportResponse)
def get_vuln_import(
    import_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> VulnImportResponse:
    """Read one vulnerability import batch detail including counts (`08-API-SPEC.md` §9)."""
    dto = runtime.vuln_service.get_import(
        tenant_id=principal.tenant_id,
        import_id=import_id,
    )
    return VulnImportResponse.model_validate(dto.model_dump())


@router.get("/findings", response_model=VulnGroupListResponse)
def list_vuln_findings(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    snapshot_id: uuid.UUID | None = None,
    snapshot: uuid.UUID | None = None,
    filter_snapshot: Annotated[uuid.UUID | None, Query(alias="filter[snapshot]")] = None,
    severity: Severity | None = None,
    filter_severity: Annotated[Severity | None, Query(alias="filter[severity]")] = None,
    mapped: bool | None = None,
    filter_mapped: Annotated[bool | None, Query(alias="filter[mapped]")] = None,
    tier: str | None = None,
    filter_tier: Annotated[str | None, Query(alias="filter[tier]")] = None,
    q: str | None = None,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> VulnGroupListResponse:
    """List root-cause vulnerability groups (`FR-X-3`, `08-API-SPEC.md` §9)."""
    page = runtime.vuln_service.list_groups(
        tenant_id=principal.tenant_id,
        snapshot_id=filter_snapshot or snapshot_id or snapshot,
        severity=filter_severity or severity,
        mapped=filter_mapped if filter_mapped is not None else mapped,
        tier=filter_tier or tier,
        query=q,
        cursor=cursor,
        limit=limit,
    )
    return VulnGroupListResponse.model_validate(page.model_dump())


@router.get("/findings/{group_id}", response_model=VulnGroupDetailResponse)
def get_vuln_finding_group(
    group_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> VulnGroupDetailResponse:
    """Read root-cause finding group details with member raw findings (`08-API-SPEC.md` §9)."""
    dto = runtime.vuln_service.get_group_detail(
        tenant_id=principal.tenant_id,
        group_id=group_id,
    )
    return VulnGroupDetailResponse.model_validate(dto.model_dump())
