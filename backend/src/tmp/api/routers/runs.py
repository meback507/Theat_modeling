"""Run orchestration, stage inspection, retry/cancel, coverage report, and SSE event routes.

Mirrors docs/spec/08-API-SPEC.md section 4.
Requirements: NFR-6, FR-L-6, FR-P-2, FR-A-3, FR-A-5.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import StreamingResponse

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import CurrentPrincipal, RuntimeDep, require_roles
from tmp.api.schemas.runs import (
    CoverageReportResponse,
    RetryStageRequest,
    RunListResponse,
    RunResponse,
    RunStageListResponse,
    RunStageResponse,
    RunStartRequest,
    RunStartResponse,
)
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import Role, RunStatus
from tmp.core.model.run_service import RunDTO

router = APIRouter(tags=["runs"])

WriterPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD, Role.ANALYST)),
]
AutomationPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD, Role.ANALYST, Role.CI_CLIENT)),
]

_SSE_STOP_STATUSES = {
    RunStatus.AWAITING_GATE,
    RunStatus.COMPLETED,
    RunStatus.FAILED,
    RunStatus.CANCELLED,
    RunStatus.BUDGET_EXCEEDED,
}


def _serialize_sse_event(run: RunDTO) -> str:
    payload = {
        "run_id": str(run.id),
        "status": run.status.value,
        "tokens_in": run.tokens_in,
        "tokens_out": run.tokens_out,
        "cost_usd": run.cost_usd,
        "stages": [{"stage": s.stage, "status": s.status} for s in run.stages],
    }
    return f"event: run_status\ndata: {json.dumps(payload)}\n\n"


@router.post("/projects/{project_id}/runs", response_model=RunStartResponse, status_code=202)
@audited(action="run.started", target_kind="run")
def start_project_run(
    request: Request,
    project_id: uuid.UUID,
    body: RunStartRequest,
    principal: AutomationPrincipal,
    runtime: RuntimeDep,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> RunStartResponse:
    """Validate mandatory inputs, create queued run idempotently, and dispatch (FR-P-2, NFR-6)."""
    created = runtime.run_service.start_run(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        approach=body.approach,
        input_ids=body.input_ids,
        config=body.config,
        baseline_version_id=body.baseline_version_id,
        idempotency_key=idempotency_key,
        actor_user_id=principal.user_id,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=created.id,
        summary={"project_id": str(project_id), "approach": created.approach},
    )
    return RunStartResponse(
        run_id=created.id,
        status_url=f"/api/v1/runs/{created.id}",
        status=created.status,
        approach=created.approach,
    )


@router.get("/projects/{project_id}/runs", response_model=RunListResponse)
def list_project_runs(
    project_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = None,
) -> RunListResponse:
    """List pipeline runs for a project with cursor pagination (NFR-6)."""
    page = runtime.run_service.list_runs(
        tenant_id=principal.tenant_id,
        project_id=project_id,
        limit=limit,
        cursor=cursor,
    )
    return RunListResponse(
        items=[RunResponse(**item.model_dump()) for item in page.items],
        next_cursor=page.next_cursor,
        total=page.total,
    )


@router.get("/runs/{run_id}", response_model=RunResponse)
def get_run(
    run_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> RunResponse:
    """Return run status, stage records, counts, tokens, cost, and warnings (FR-L-6, NFR-6)."""
    run = runtime.run_service.get_run(tenant_id=principal.tenant_id, run_id=run_id)
    return RunResponse(**run.model_dump())


@router.get("/runs/{run_id}/stages", response_model=RunStageListResponse)
def list_run_stages(
    run_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> RunStageListResponse:
    """List ordered stage records for a pipeline run (NFR-6)."""
    stages = runtime.run_service.list_stages(tenant_id=principal.tenant_id, run_id=run_id)
    return RunStageListResponse(items=[RunStageResponse(**s.model_dump()) for s in stages])


@router.get("/runs/{run_id}/coverage-report", response_model=CoverageReportResponse)
def get_run_coverage_report(
    run_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> CoverageReportResponse:
    """Return extraction tier coverage metrics for a run (FR-C-11)."""
    cov = runtime.run_service.get_coverage_report(tenant_id=principal.tenant_id, run_id=run_id)
    return CoverageReportResponse(**cov.model_dump())


@router.post("/runs/{run_id}/cancel", response_model=RunResponse)
@audited(action="run.cancelled", target_kind="run")
def cancel_run(
    request: Request,
    run_id: uuid.UUID,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> RunResponse:
    """Cancel an active run and preserve partial results (NFR-6)."""
    cancelled = runtime.run_service.cancel_run(tenant_id=principal.tenant_id, run_id=run_id)
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=cancelled.id,
        summary={"status": cancelled.status.value},
    )
    return RunResponse(**cancelled.model_dump())


@router.post("/runs/{run_id}/retry-stage", response_model=RunResponse)
@audited(action="run.stage_retried", target_kind="run")
def retry_run_stage(
    request: Request,
    run_id: uuid.UUID,
    body: RetryStageRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> RunResponse:
    """Reset the targeted stage and resume execution from the last completed checkpoint (NFR-6)."""
    updated = runtime.run_service.retry_stage(
        tenant_id=principal.tenant_id,
        run_id=run_id,
        stage=body.stage,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=updated.id,
        summary={"stage": body.stage, "status": updated.status.value},
    )
    return RunResponse(**updated.model_dump())


@router.get("/runs/{run_id}/events")
async def stream_run_events(
    run_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    follow: bool = Query(default=True),
) -> StreamingResponse:
    """Stream Server-Sent Events describing run and stage progress (08-API-SPEC section 4)."""
    tenant_id = principal.tenant_id
    initial = runtime.run_service.get_run(tenant_id=tenant_id, run_id=run_id)
    worker_cfg = runtime.settings.workers

    async def _event_stream() -> AsyncIterator[str]:
        last_payload = _serialize_sse_event(initial)
        yield last_payload
        if not follow or initial.status in _SSE_STOP_STATUSES:
            return
        for _ in range(max(1, worker_cfg.sse_max_events)):
            await asyncio.sleep(max(0.05, worker_cfg.sse_poll_interval_seconds))
            current = runtime.run_service.get_run(tenant_id=tenant_id, run_id=run_id)
            next_payload = _serialize_sse_event(current)
            if next_payload != last_payload:
                last_payload = next_payload
                yield next_payload
            else:
                yield ": heartbeat\n\n"
            if current.status in _SSE_STOP_STATUSES:
                return

    return StreamingResponse(_event_stream(), media_type="text/event-stream")
