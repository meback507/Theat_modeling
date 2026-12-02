"""Vulnerability Context routes (`/api/v1/vuln/*`, feature-flagged, `08-API-SPEC.md` §9).

Requirements: FR-X-1, FR-X-2, FR-X-3, FR-I-4, FR-A-3, FR-A-5.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from starlette.datastructures import UploadFile as StarletteUploadFile

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import CurrentPrincipal, RuntimeDep, require_roles
from tmp.api.schemas.vuln import (
    VulnAssessmentListResponse,
    VulnAssessmentResponse,
    VulnAssessmentRunRequest,
    VulnControlEffectivenessListResponse,
    VulnControlsPutRequest,
    VulnDecisionCreateRequest,
    VulnDecisionResponse,
    VulnDecisionSignOffRequest,
    VulnExportRequest,
    VulnGroupDetailResponse,
    VulnGroupListResponse,
    VulnGroupMappingRequest,
    VulnImportBatchResponse,
    VulnImportListResponse,
    VulnImportResponse,
    VulnIntelUploadResponse,
    VulnSnapshotCreateRequest,
    VulnSnapshotListResponse,
    VulnSnapshotResponse,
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
WriterPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD, Role.ANALYST)),
]
SecurityLeadPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.SECURITY_LEAD)),
]


def _parse_optional_uuid(raw: object, field_name: str) -> uuid.UUID | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return uuid.UUID(raw.strip())
    except ValueError as exc:
        raise ValidationError(f"Invalid {field_name} UUID") from exc


@router.post(
    "/snapshots",
    response_model=VulnSnapshotResponse,
    status_code=201,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {"schema": VulnSnapshotCreateRequest.model_json_schema()},
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["source"],
                        "properties": {
                            "source": {
                                "type": "string",
                                "enum": ["platform_model", "otm_import", "none"],
                            },
                            "project_id": {"type": "string", "format": "uuid"},
                            "model_version_id": {"type": "string", "format": "uuid"},
                            "file": {"type": "string", "format": "binary"},
                        },
                    }
                },
            },
        }
    },
)
@audited(action="vuln.snapshot.created", target_kind="vuln_snapshot")
async def create_vuln_snapshot(
    request: Request,
    principal: AutomationPrincipal,
    runtime: RuntimeDep,
) -> VulnSnapshotResponse:
    """Freeze an immutable `platform_model`, `otm_import`, or `none` snapshot (FR-X-4, FR-X-5)."""
    content_type = request.headers.get("content-type", "").lower()
    if "multipart/form-data" in content_type:
        form = await request.form()
        src_raw = form.get("source")
        source = src_raw.strip() if isinstance(src_raw, str) and src_raw.strip() else "otm_import"
        proj_id = _parse_optional_uuid(form.get("project_id"), "project_id")
        ver_id = _parse_optional_uuid(form.get("model_version_id"), "model_version_id")
        uploaded = form.get("file")
        otm_bytes: bytes | None = None
        otm_fname = "architecture.otm.yaml"
        if isinstance(uploaded, StarletteUploadFile):
            otm_bytes = await uploaded.read()
            otm_fname = uploaded.filename or otm_fname
        dto = runtime.vuln_service.freeze_snapshot(
            tenant_id=principal.tenant_id,
            source=source,
            project_id=proj_id,
            model_version_id=ver_id,
            otm_filename=otm_fname,
            otm_bytes=otm_bytes,
        )
    else:
        try:
            payload = await request.json()
        except Exception as exc:
            raise ValidationError("Expected JSON body or multipart/form-data") from exc
        body = VulnSnapshotCreateRequest.model_validate(payload)
        dto = runtime.vuln_service.freeze_snapshot(
            tenant_id=principal.tenant_id,
            source=body.source,
            project_id=body.project_id,
            model_version_id=body.model_version_id,
            otm_dict=body.otm,
        )

    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.id,
        summary={"source": dto.source, "node_count": dto.node_count},
    )
    return VulnSnapshotResponse.model_validate(dto.model_dump())


@router.get("/snapshots", response_model=VulnSnapshotListResponse)
def list_vuln_snapshots(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    project_id: uuid.UUID | None = None,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> VulnSnapshotListResponse:
    """List frozen Vulnerability Context snapshots within the tenant (`08-API-SPEC.md` §9)."""
    page = runtime.vuln_service.list_snapshots(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        cursor=cursor,
        limit=limit,
    )
    return VulnSnapshotListResponse.model_validate(page.model_dump())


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


@router.post("/findings/{group_id}/mapping", response_model=VulnGroupDetailResponse)
@audited(action="vuln.finding.remapped", target_kind="vuln_group")
def remap_vuln_finding_group(
    request: Request,
    group_id: uuid.UUID,
    body: VulnGroupMappingRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> VulnGroupDetailResponse:
    """Manually remap a finding root-cause group to a snapshot node (`08-API-SPEC.md` §9)."""
    dto = runtime.vuln_service.remap_finding_group(
        tenant_id=principal.tenant_id,
        group_id=group_id,
        node_stable_key=body.node_stable_key,
        snapshot_id=body.snapshot_id,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.id,
        summary={"node_stable_key": dto.mapped_node_key, "status": dto.mapping_status},
    )
    return VulnGroupDetailResponse.model_validate(dto.model_dump())


@router.put(
    "/intel/{kind}",
    response_model=VulnIntelUploadResponse,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {"file": {"type": "string", "format": "binary"}},
                    }
                },
                "application/json": {"schema": {"type": "object"}},
                "text/csv": {"schema": {"type": "string"}},
            },
        }
    },
)
@audited(action="vuln.intel.uploaded", target_kind="vuln_exploit_intel")
async def upload_vuln_exploit_intel(
    request: Request,
    kind: str,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> VulnIntelUploadResponse:
    """Upload FIRST EPSS or CISA KEV exploit intel catalog (`FR-X-5`, `08-API-SPEC` §9)."""
    rate = runtime.upload_limiter.check(f"upload:{principal.tenant_id}:{principal.user_id}")
    if not rate.allowed:
        raise RateLimitedError(
            "Too many upload requests. Try again later.", retry_after=rate.retry_after
        )

    content_type = request.headers.get("content-type", "").lower()
    raw_bytes: bytes = b""
    filename = f"{kind.lower()}.dat"
    if "multipart/form-data" in content_type:
        form = await request.form()
        for field_name in ("file", "files"):
            item = form.get(field_name)
            if isinstance(item, StarletteUploadFile):
                raw_bytes = await item.read()
                filename = item.filename or filename
                break
        if not raw_bytes:
            raise ValidationError("Multipart file field 'file' is required")
    else:
        raw_bytes = await request.body()

    dto = runtime.vuln_service.upload_exploit_intel(
        tenant_id=principal.tenant_id,
        kind=kind,
        content=raw_bytes,
        filename=filename,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=principal.tenant_id,
        summary={"kind": dto.kind, "records": dto.records_processed},
    )
    return VulnIntelUploadResponse.model_validate(dto.model_dump())


@router.get(
    "/snapshots/{snapshot_id}/controls", response_model=VulnControlEffectivenessListResponse
)
def get_vuln_snapshot_controls(
    snapshot_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> VulnControlEffectivenessListResponse:
    """List control effectiveness records per attack class on a snapshot (`FR-X-11`)."""
    res = runtime.vuln_service.list_snapshot_controls(
        tenant_id=principal.tenant_id, snapshot_id=snapshot_id
    )
    return VulnControlEffectivenessListResponse.model_validate(res.model_dump())


@router.put(
    "/snapshots/{snapshot_id}/controls", response_model=VulnControlEffectivenessListResponse
)
@audited(action="vuln.controls.updated", target_kind="vuln_snapshot")
def put_vuln_snapshot_controls(
    request: Request,
    snapshot_id: uuid.UUID,
    body: VulnControlsPutRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> VulnControlEffectivenessListResponse:
    """Record per-attack-class control effectiveness; `verified=true` requires evidence."""
    res = runtime.vuln_service.put_snapshot_controls(
        tenant_id=principal.tenant_id,
        snapshot_id=snapshot_id,
        controls=[c.model_dump() for c in body.controls],
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=snapshot_id,
        summary={"controls_count": len(body.controls)},
    )
    return VulnControlEffectivenessListResponse.model_validate(res.model_dump())


@router.post("/assessments", response_model=VulnAssessmentListResponse)
@audited(action="vuln.assessment.run", target_kind="vuln_snapshot")
def run_vuln_assessments(
    request: Request,
    body: VulnAssessmentRunRequest,
    principal: AutomationPrincipal,
    runtime: RuntimeDep,
) -> VulnAssessmentListResponse:
    """Assess finding groups deterministically on a frozen snapshot (+ optional P-VULN-EXPLAIN)."""
    page = runtime.vuln_service.assess_snapshot(
        tenant_id=principal.tenant_id,
        snapshot_id=body.snapshot_id,
        group_ids=body.group_ids,
        questionnaire=body.questionnaire,
        use_llm_explanation=body.use_llm_explanation,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=body.snapshot_id,
        summary={"assessed": page.total},
    )
    return VulnAssessmentListResponse.model_validate(page.model_dump())


@router.get("/assessments", response_model=VulnAssessmentListResponse)
def list_vuln_assessments(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    snapshot_id: uuid.UUID | None = None,
    group_id: uuid.UUID | None = None,
    tier: str | None = None,
    re_review_required: bool | None = None,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> VulnAssessmentListResponse:
    """List contextualized vulnerability assessments within the tenant."""
    page = runtime.vuln_service.list_assessments(
        tenant_id=principal.tenant_id,
        snapshot_id=snapshot_id,
        group_id=group_id,
        tier=tier,
        re_review_required=re_review_required,
        cursor=cursor,
        limit=limit,
    )
    return VulnAssessmentListResponse.model_validate(page.model_dump())


@router.get("/assessments/{assessment_id}", response_model=VulnAssessmentResponse)
def get_vuln_assessment(
    assessment_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> VulnAssessmentResponse:
    """Read one vulnerability assessment with factor evidence and decisions."""
    dto = runtime.vuln_service.get_assessment(
        tenant_id=principal.tenant_id, assessment_id=assessment_id
    )
    return VulnAssessmentResponse.model_validate(dto.model_dump())


@router.post(
    "/assessments/{assessment_id}/decisions",
    response_model=VulnDecisionResponse,
    status_code=201,
)
@audited(action="vuln.decision.created", target_kind="vuln_assessment")
def create_vuln_decision(
    request: Request,
    assessment_id: uuid.UUID,
    body: VulnDecisionCreateRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> VulnDecisionResponse:
    """Record a confirm, override, or guarded downgrade proposal (`FR-X-9`, `08-API-SPEC` §9)."""
    dto = runtime.vuln_service.create_decision(
        tenant_id=principal.tenant_id,
        assessment_id=assessment_id,
        action=body.action,
        target_tier=body.target_tier,
        reason=body.reason,
        evidence_ids=body.evidence_ids,
        expires_at=body.expires_at,
        re_review_on_snapshot_change=body.re_review_on_snapshot_change,
        actor_id=principal.user_id,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=assessment_id,
        summary={"decision_id": str(dto.id), "action": dto.action, "target_tier": dto.target_tier},
    )
    return VulnDecisionResponse.model_validate(dto.model_dump())


@router.post("/decisions/{decision_id}/sign-off", response_model=VulnDecisionResponse)
@audited(action="vuln.decision.signed_off", target_kind="vuln_decision")
def sign_off_vuln_decision(
    request: Request,
    decision_id: uuid.UUID,
    body: VulnDecisionSignOffRequest,
    principal: SecurityLeadPrincipal,
    runtime: RuntimeDep,
) -> VulnDecisionResponse:
    """Security Lead sign-off approving or rejecting a downgrade proposal (`FR-X-9`)."""
    dto = runtime.vuln_service.sign_off_decision(
        tenant_id=principal.tenant_id,
        decision_id=decision_id,
        approve=body.approve,
        note=body.note,
        actor_id=principal.user_id,
        actor_role=principal.role,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=decision_id,
        summary={"approve": body.approve, "action": dto.action},
    )
    return VulnDecisionResponse.model_validate(dto.model_dump())


@router.post("/exports")
@audited(action="vuln.export.created", target_kind="vuln_export")
def export_vuln_findings(
    request: Request,
    body: VulnExportRequest,
    principal: AutomationPrincipal,
    runtime: RuntimeDep,
) -> Response:
    """Export prioritized findings, VEX (OpenVEX/CycloneDX), or reports (`FR-X-12`, `FR-X-13`)."""
    res = runtime.vuln_service.export_findings(
        tenant_id=principal.tenant_id,
        fmt=body.format,
        snapshot_id=body.snapshot_id,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=res.snapshot_id,
        summary={"format": res.format, "sha256": res.sha256},
    )
    return Response(
        content=res.content,
        media_type=res.media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{res.filename}"',
            "X-Artifact-URI": res.storage_uri,
            "X-Content-SHA256": res.sha256,
        },
    )
