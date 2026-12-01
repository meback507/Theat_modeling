"""Celery tasks driving idempotent, resumable pipeline runs and stages.

Requirements: NFR-6, FR-L-6.
"""

from __future__ import annotations

import uuid

from tmp.core.common.config import AppSettings, load_settings
from tmp.core.common.db import create_db_engine, create_session_factory
from tmp.core.common.exceptions import ServiceUnavailableError
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.llm.providers import LLMProvider
from tmp.core.model.run_service import (
    RunService,
    StageExecutionOutcome,
    StageExecutionResult,
    StageHandler,
)
from tmp.engine.scoring import execute_scoring_stage
from tmp.engine.stage import execute_threat_generation_stage
from tmp.ingestion.artifacts.stage import (
    execute_extract_documents_stage,
    execute_normalize_model_stage,
    execute_parse_artifacts_stage,
)
from tmp.ingestion.code.stage import (
    execute_acquire_stage,
    execute_adapters_stage,
    execute_assemble_stage,
    execute_deployment_artifacts_stage,
    execute_gap_fill_stage,
    execute_gap_questions_stage,
    execute_inventory_stage,
    execute_security_facts_stage,
)
from tmp.outputs.req_tests import generate_requirements_and_tests_for_version
from tmp.verification.stage import execute_verifying_stage
from tmp.workers.celery_app import celery_app


def _make_worker_stage_handler(
    settings: AppSettings,
    factory: object,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    *,
    llm_provider: LLMProvider | None = None,
) -> StageHandler:
    from sqlalchemy.orm import Session, sessionmaker

    typed_factory: sessionmaker[Session] | None = (
        factory if isinstance(factory, sessionmaker) else None
    )
    artifact_store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)

    def _dispatch_stage(stage: str, input_hash: str) -> StageExecutionResult:
        if typed_factory is None:
            return StageExecutionResult(outcome=StageExecutionOutcome.COMPLETED)
        if stage == "acquire":
            return execute_acquire_stage(
                session_factory=typed_factory,
                artifact_store=artifact_store,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
            )
        if stage == "parse_artifacts":
            return execute_parse_artifacts_stage(
                session_factory=typed_factory,
                artifact_store=artifact_store,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
            )
        if stage == "extract_documents":
            return execute_extract_documents_stage(
                session_factory=typed_factory,
                artifact_store=artifact_store,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
                llm_provider=llm_provider,
            )
        if stage == "normalize_model":
            return execute_normalize_model_stage(
                session_factory=typed_factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
            )
        if stage == "inventory":
            return execute_inventory_stage(
                session_factory=typed_factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
            )
        if stage == "adapters":
            return execute_adapters_stage(
                session_factory=typed_factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
            )
        if stage == "security_facts":
            return execute_security_facts_stage(
                session_factory=typed_factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
            )
        if stage == "deployment_artifacts":
            return execute_deployment_artifacts_stage(
                session_factory=typed_factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
            )
        if stage == "gap_fill":
            return execute_gap_fill_stage(
                session_factory=typed_factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
                llm_provider=llm_provider,
            )
        if stage == "assemble":
            return execute_assemble_stage(
                session_factory=typed_factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
            )
        if stage == "gap_questions":
            return execute_gap_questions_stage(
                session_factory=typed_factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
                llm_provider=llm_provider,
            )
        if stage == "threat_generation":
            return execute_threat_generation_stage(
                session_factory=typed_factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
                provider=llm_provider,
            )
        if stage == "verifying":
            return execute_verifying_stage(
                session_factory=typed_factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
                provider=llm_provider,
                artifact_store=artifact_store,
            )
        if stage == "scoring":
            score_res = execute_scoring_stage(
                session_factory=typed_factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=input_hash,
                provider=llm_provider,
            )
            if (
                score_res.outcome == StageExecutionOutcome.COMPLETED
                and score_res.result_version_id is not None
            ):
                from tmp.core.common.db import tenant_session
                from tmp.core.model.orm import ModelVersionORM

                with tenant_session(typed_factory, tenant_id) as req_sess:
                    ver_obj = req_sess.get(ModelVersionORM, score_res.result_version_id)
                    if ver_obj is not None:
                        req_res = generate_requirements_and_tests_for_version(
                            session=req_sess,
                            tenant_id=tenant_id,
                            version_id=ver_obj.id,
                            project_id=ver_obj.project_id,
                            run_id=run_id,
                            gateway=None,
                        )
                        req_sess.commit()
                        counts = dict(score_res.counts)
                        counts["requirements_created"] = req_res.requirements_created
                        counts["test_cases_created"] = req_res.test_cases_created
                        score_res = score_res.model_copy(update={"counts": counts})
            return score_res
        return StageExecutionResult(outcome=StageExecutionOutcome.COMPLETED)

    return _dispatch_stage


def _build_worker_run_service() -> RunService:
    settings = load_settings()
    engine = create_db_engine(settings.database_url) if settings.database_url else None
    factory = create_session_factory(engine) if engine is not None else None
    return RunService(
        session_factory=factory,
        settings=settings,
        stage_handler_factory=lambda tid, rid: _make_worker_stage_handler(
            settings, factory, tid, rid
        ),
    )


@celery_app.task(
    name="tmp.workers.execute_run",
    bind=True,
    autoretry_for=(ServiceUnavailableError, ConnectionError),
    retry_backoff=load_settings().workers.retry_backoff_seconds,
    retry_backoff_max=load_settings().workers.retry_backoff_max_seconds,
    max_retries=load_settings().workers.stage_max_retries,
)
def execute_run_task(
    _self: object,
    tenant_id: str,
    run_id: str,
    *,
    post_gate: bool = False,
) -> dict[str, str]:
    """Execute pre-gate or post-gate stages idempotently for a queued run (NFR-6)."""
    svc = _build_worker_run_service()
    tid = uuid.UUID(tenant_id)
    rid = uuid.UUID(run_id)
    handler: StageHandler | None = None
    if post_gate:
        result = svc.resume_post_gate(tenant_id=tid, run_id=rid, handler=handler)
    else:
        result = svc.resume_pre_gate(tenant_id=tid, run_id=rid, handler=handler)
    return {"run_id": str(result.id), "status": result.status.value}


@celery_app.task(
    name="tmp.workers.execute_stage",
    bind=True,
    autoretry_for=(ServiceUnavailableError, ConnectionError),
    retry_backoff=load_settings().workers.retry_backoff_seconds,
    retry_backoff_max=load_settings().workers.retry_backoff_max_seconds,
    max_retries=load_settings().workers.stage_max_retries,
)
def execute_stage_task(
    _self: object,
    tenant_id: str,
    run_id: str,
    stage: str,
    input_hash: str,
) -> dict[str, str]:
    """Execute one idempotent run stage keyed by (run_id, stage, input_hash)."""
    _ = input_hash
    svc = _build_worker_run_service()
    tid = uuid.UUID(tenant_id)
    rid = uuid.UUID(run_id)
    stage_dto = svc.execute_stage(tenant_id=tid, run_id=rid, stage=stage)
    # Continue remaining pipeline stages from this checkpoint
    run_dto = svc.resume_pre_gate(tenant_id=tid, run_id=rid)
    return {
        "run_id": str(run_dto.id),
        "stage": stage_dto.stage,
        "stage_status": stage_dto.status,
        "run_status": run_dto.status.value,
    }
