"""Model versions, graph, facts, environment, and Confirmation Gate routes (`08-API-SPEC.md` §5).

Requirements: FR-E-1..FR-E-3, FR-G-1..FR-G-5, FR-M-3, FR-A-3, FR-A-5.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import CurrentPrincipal, RuntimeDep, require_roles
from tmp.api.schemas.environment import EnvironmentProfileResponse
from tmp.api.schemas.gate import (
    BulkConfirmRequest,
    BulkConfirmResponse,
    FactListResponse,
    FactPatchRequest,
    GateApproveRequest,
    GateApproveResponse,
    GateFactSnapshotResponse,
    GateItemResolveRequest,
    GateItemResponse,
    GateQueueResponse,
    HybridDriftReportResponse,
    ModelGraphResponse,
    ModelVersionListResponse,
    ModelVersionSummaryResponse,
    NodeDetailResponse,
    VersionDiffResponse,
)
from tmp.api.schemas.risk import Coverage360MatrixResponse
from tmp.core.common.exceptions import ValidationError
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import FactStatus, Layer, Role, SourceType
from tmp.verification.hybrid import get_version_hybrid_drift

router = APIRouter(tags=["versions"])

WriterPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD, Role.ANALYST)),
]


@router.get("/projects/{project_id}/versions", response_model=ModelVersionListResponse)
def list_project_versions(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> ModelVersionListResponse:
    """List model versions belonging to a project."""
    dtos = runtime.gate_service.list_project_versions(
        tenant_id=principal.tenant_id,
        project_id=project_id,
    )
    return ModelVersionListResponse(
        items=[ModelVersionSummaryResponse.model_validate(d.model_dump()) for d in dtos]
    )


@router.get("/versions/{version_id}", response_model=ModelVersionSummaryResponse)
def get_version_summary(
    version_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> ModelVersionSummaryResponse:
    """Return model version metadata, completeness, coverage, and open gate item count."""
    dto = runtime.gate_service.get_version_summary(
        tenant_id=principal.tenant_id,
        version_id=version_id,
    )
    return ModelVersionSummaryResponse.model_validate(dto.model_dump())


@router.get("/versions/{version_id}/graph", response_model=ModelGraphResponse)
def get_version_graph(
    version_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    layer: Layer | None = None,
    min_confidence: float | None = Query(default=None, ge=0.0, le=1.0),
    include_unconfirmed: bool = True,
) -> ModelGraphResponse:
    """Return filtered model graph nodes and edges."""
    dto = runtime.gate_service.get_version_graph(
        tenant_id=principal.tenant_id,
        version_id=version_id,
        layer=layer,
        min_confidence=min_confidence,
        include_unconfirmed=include_unconfirmed,
    )
    return ModelGraphResponse.model_validate(dto.model_dump())


@router.get("/versions/{version_id}/nodes/{node_id}", response_model=NodeDetailResponse)
def get_version_node_detail(
    version_id: uuid.UUID,
    node_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> NodeDetailResponse:
    """Return node detail, facts, evidence, and linked threat IDs."""
    dto = runtime.gate_service.get_node_detail(
        tenant_id=principal.tenant_id,
        version_id=version_id,
        node_id=node_id,
    )
    return NodeDetailResponse.model_validate(dto.model_dump())


@router.get("/versions/{version_id}/facts", response_model=FactListResponse)
def list_version_facts(
    version_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    key: str | None = None,
    status: FactStatus | None = None,
    source_type: SourceType | None = None,
    subject_id: uuid.UUID | None = None,
) -> FactListResponse:
    """List filtered facts for a model version."""
    dtos = runtime.gate_service.list_version_facts(
        tenant_id=principal.tenant_id,
        version_id=version_id,
        key=key,
        status=status,
        source_type=source_type,
        subject_id=subject_id,
    )
    return FactListResponse(
        items=[GateFactSnapshotResponse.model_validate(d.model_dump()) for d in dtos]
    )


@router.patch("/facts/{fact_id}", response_model=GateFactSnapshotResponse)
@audited(action="fact.updated", target_kind="fact")
def patch_fact(
    request: Request,
    fact_id: uuid.UUID,
    body: FactPatchRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> GateFactSnapshotResponse:
    """Edit a fact directly, locking it as human-sourced (FR-G-2, FR-M-3)."""
    dto = runtime.gate_service.patch_fact(
        tenant_id=principal.tenant_id,
        fact_id=fact_id,
        value=body.value,
        note=body.note,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.id,
        summary={"key": dto.key, "status": dto.status.value, "locked": dto.locked},
    )
    return GateFactSnapshotResponse.model_validate(dto.model_dump())


@router.get("/versions/{version_id}/gate", response_model=GateQueueResponse)
def get_version_gate(
    version_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> GateQueueResponse:
    """Return Confirmation Gate ranked queue with side-by-side evidence (FR-G-1, FR-G-5)."""
    dto = runtime.gate_service.get_gate_queue(
        tenant_id=principal.tenant_id,
        version_id=version_id,
    )
    return GateQueueResponse.model_validate(dto.model_dump())


@router.post("/gate-items/{gate_item_id}/resolve", response_model=GateItemResponse)
@audited(action="gate.resolved", target_kind="gate_item")
def resolve_gate_item(
    request: Request,
    gate_item_id: uuid.UUID,
    body: GateItemResolveRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> GateItemResponse:
    """Confirm, edit, reject, or mark unknown a Confirmation Gate item (FR-G-2)."""
    dto = runtime.gate_service.resolve_gate_item(
        tenant_id=principal.tenant_id,
        gate_item_id=gate_item_id,
        action=body.action,
        actor_user_id=principal.user_id,
        value=body.value,
        note=body.note,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=dto.id,
        summary={
            "version_id": str(dto.version_id),
            "action": body.action,
            "state": dto.state,
        },
    )
    return GateItemResponse.model_validate(dto.model_dump())


@router.post("/versions/{version_id}/gate/bulk-confirm", response_model=BulkConfirmResponse)
@audited(action="gate.bulk_confirmed", target_kind="model_version")
def bulk_confirm_gate(
    request: Request,
    version_id: uuid.UUID,
    body: BulkConfirmRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> BulkConfirmResponse:
    """Bulk confirm proposed gate items above min_confidence or undo via undo_token (FR-G-4)."""
    if body.undo_token is not None:
        dto = runtime.gate_service.undo_bulk_confirm(
            tenant_id=principal.tenant_id,
            version_id=version_id,
            undo_token=body.undo_token,
            actor_user_id=principal.user_id,
        )
        summary: dict[str, object] = {"mode": "undo", "undone_count": dto.undone_count}
    elif body.min_confidence is not None:
        dto = runtime.gate_service.bulk_confirm(
            tenant_id=principal.tenant_id,
            version_id=version_id,
            min_confidence=body.min_confidence,
            actor_user_id=principal.user_id,
        )
        summary = {
            "mode": "confirm",
            "min_confidence": body.min_confidence,
            "confirmed_count": dto.confirmed_count,
        }
    else:
        raise ValidationError("Provide either min_confidence or undo_token")

    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=version_id,
        summary=summary,
    )
    return BulkConfirmResponse.model_validate(dto.model_dump())


@router.post("/versions/{version_id}/gate/approve", response_model=GateApproveResponse)
@audited(action="gate.approved", target_kind="model_version")
def approve_gate(
    request: Request,
    version_id: uuid.UUID,
    body: GateApproveRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> GateApproveResponse:
    """Approve confirmed model or skip gate (propagating unconfirmed_model label) (FR-G-3)."""
    dto = runtime.gate_service.approve_gate(
        tenant_id=principal.tenant_id,
        version_id=version_id,
        skip=body.skip,
        actor_user_id=principal.user_id,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=version_id,
        summary={
            "skip": dto.skipped,
            "is_confirmed": dto.is_confirmed,
            "unconfirmed_model": dto.unconfirmed_model,
        },
    )
    return GateApproveResponse.model_validate(dto.model_dump())


@router.get("/versions/{version_id}/environment", response_model=EnvironmentProfileResponse)
def get_version_environment_profile(
    version_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> EnvironmentProfileResponse:
    """Return the standalone FR-E-1 Environment Profile with per-field provenance."""
    dto = runtime.project_service.get_environment_profile(
        tenant_id=principal.tenant_id,
        version_id=version_id,
    )
    return EnvironmentProfileResponse.model_validate(dto.model_dump())


@router.get("/versions/{version_id}/coverage", response_model=Coverage360MatrixResponse)
def get_version_coverage_matrix(
    version_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> Coverage360MatrixResponse:
    """Return 9-layer 360 coverage matrix including hatched not-assessed layers (FR-T-10)."""
    dto = runtime.risk_service.get_version_coverage_360(
        tenant_id=principal.tenant_id,
        version_id=version_id,
    )
    return Coverage360MatrixResponse.model_validate(dto.model_dump())


@router.get("/versions/{version_a}/diff/{version_b}", response_model=VersionDiffResponse)
def get_versions_diff(
    version_a: uuid.UUID,
    version_b: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> VersionDiffResponse:
    """Return canonical node, fact, and threat diff between versions A and B (FR-M-4, FR-R-4)."""
    diff = runtime.gate_service.get_version_diff(
        tenant_id=principal.tenant_id,
        version_a_id=version_a,
        version_b_id=version_b,
    )
    return VersionDiffResponse.model_validate(diff.model_dump())


@router.get("/versions/{version_id}/hybrid-drift", response_model=HybridDriftReportResponse)
def get_version_hybrid_drift_report(
    version_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> HybridDriftReportResponse:
    """Reconcile code vs design artifacts for a model version and report drift (FR-D-8)."""
    report = get_version_hybrid_drift(
        runtime.gate_service.session_factory,
        tenant_id=principal.tenant_id,
        version_id=version_id,
    )
    return HybridDriftReportResponse.model_validate(report.model_dump())
