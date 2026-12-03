"""Step 33 integration tests: feature-flagged vision stage -> Confirmation Gate (FR-D-5)."""

from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair
from tests.unit.test_FR_D_5_vision_diagram_extraction import MINIMAL_PNG, SCANNED_PDF

from tmp.core.common.config import (
    AppSettings,
    FeatureFlags,
    LLMJobClassConfig,
    LLMSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.llm.orm import LLMCallORM
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import Role
from tmp.core.model.gate_service import GateService
from tmp.core.model.orm import FactORM, NodeORM
from tmp.core.model.project_service import ProjectService
from tmp.core.model.repos_project import RunRepository
from tmp.core.model.repositories import UserRepository
from tmp.core.model.run_service import RunService
from tmp.ingestion.artifacts.stage import execute_extract_documents_stage
from tmp.workers.tasks import _make_worker_stage_handler


class _ScriptedVisionStageProvider:
    def complete(self, request: object) -> object:
        from tmp.core.llm.providers import ProviderResponse

        _ = request
        return ProviderResponse(
            content=json.dumps(
                {
                    "components": [
                        {
                            "name": "AI Intake Service",
                            "type": "service",
                            "technology": "FastAPI",
                            "evidence_ids": ["E1"],
                            "confidence": 0.95,
                        },
                        {
                            "name": "Telemetry Lake",
                            "type": "datastore",
                            "technology": "S3",
                            "evidence_ids": ["E1"],
                            "confidence": 0.88,
                        },
                    ],
                    "actors": [],
                    "flows": [
                        {
                            "from": "AI Intake Service",
                            "to": "Telemetry Lake",
                            "protocol": "HTTPS",
                            "authn": "IAM",
                            "data_classes": ["internal"],
                            "evidence_ids": ["E1"],
                            "confidence": 0.9,
                        }
                    ],
                    "boundaries": [],
                    "unresolved": [],
                }
            ),
            tokens_in=140,
            tokens_out=80,
            cost_usd=0.002,
        )


def _settings(postgres_url: str, tmp_path: Path, *, vision_enabled: bool) -> AppSettings:
    job_classes = {
        k: LLMJobClassConfig(
            provider="primary", model="vision-eval", max_tokens=3000, temperature=0.0
        )
        for k in ("extraction", "reasoning", "vision", "reporting")
    }
    return load_settings().model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_path / "artifacts").as_uri(),
            "features": FeatureFlags(vision_input=vision_enabled),
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                vision_confidence_cap=0.5,
                providers=[
                    {
                        "name": "primary",
                        "kind": "openai_compatible",
                        "api_base": "http://localhost:11434/v1",
                    }
                ],
                job_classes=job_classes,
            ),
        }
    )


def test_FR_D_5_vision_stage_always_routes_low_confidence_items_to_gate_pg(
    migrated_engine: Engine,
    postgres_url: str,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-D-5: Enabled vision flag persists capped nodes/facts and routes all to gate."""
    factory = create_session_factory(migrated_engine)
    store = FilesystemArtifactStore(artifact_uri=(tmp_path / "artifacts").as_uri())

    with tenant_session(factory, tenant.tenant_a) as session:
        user = UserRepository(session).create_user(
            email="vision33@tenant-a.test",
            name="Vision Lead",
            password_hash=hash_password("Vision33!Pass"),
            role=Role.ADMIN,
        )
        session.commit()
        user_id = user.id

    # 1) Feature flag OFF: image upload warns and invokes zero vision calls
    cfg_off = _settings(postgres_url, tmp_path, vision_enabled=False)
    proj_svc_off = ProjectService(settings=cfg_off, session_factory=factory, artifact_store=store)
    run_svc_off = RunService(settings=cfg_off, session_factory=factory)
    proj_off = proj_svc_off.create_project(
        tenant_id=tenant.tenant_a,
        created_by=user_id,
        creator_role=Role.ADMIN,
        kind="application",
        name="vision-off-app",
        purpose="Check disabled flag",
        methodology="stride",
        taxonomies=["cwe"],
    )
    proj_svc_off.register_file_input(
        tenant_id=tenant.tenant_a,
        project_id=proj_off.id,
        kind="diagram",
        approach="artifact",
        filename="arch_off.png",
        content_type="image/png",
        content=MINIMAL_PNG,
        created_by=user_id,
    )
    run_off = run_svc_off.start_run(
        tenant_id=tenant.tenant_a,
        project_id=proj_off.id,
        approach="artifact",
        actor_user_id=user_id,
    )
    res_off = execute_extract_documents_stage(
        session_factory=factory,
        artifact_store=store,
        settings=cfg_off,
        tenant_id=tenant.tenant_a,
        run_id=run_off.id,
        input_hash="h-off",
        llm_provider=_ScriptedVisionStageProvider(),
    )
    assert "vision_input_feature_disabled" in res_off.warnings

    # 2) Feature flag ON: PNG + scanned PDF diagram route through P-DIAGRAM-VISION -> Gate
    cfg_on = _settings(postgres_url, tmp_path, vision_enabled=True)
    proj_svc = ProjectService(settings=cfg_on, session_factory=factory, artifact_store=store)
    run_svc = RunService(
        settings=cfg_on,
        session_factory=factory,
        stage_handler_factory=lambda tid, rid: _make_worker_stage_handler(
            cfg_on, factory, tid, rid
        ),
    )
    proj = proj_svc.create_project(
        tenant_id=tenant.tenant_a,
        created_by=user_id,
        creator_role=Role.ADMIN,
        kind="application",
        name="vision-on-app",
        purpose="Cloud diagram extraction",
        methodology="stride",
        taxonomies=["cwe"],
    )
    proj_svc.register_file_input(
        tenant_id=tenant.tenant_a,
        project_id=proj.id,
        kind="diagram",
        approach="artifact",
        filename="system_board.png",
        content_type="image/png",
        content=MINIMAL_PNG,
        created_by=user_id,
    )
    proj_svc.register_file_input(
        tenant_id=tenant.tenant_a,
        project_id=proj.id,
        kind="diagram",
        approach="artifact",
        filename="scanned_flow.pdf",
        content_type="application/pdf",
        content=SCANNED_PDF,
        created_by=user_id,
    )
    started = run_svc.start_run(
        tenant_id=tenant.tenant_a,
        project_id=proj.id,
        approach="artifact",
        actor_user_id=user_id,
    )
    parse_dto = run_svc.execute_stage(
        tenant_id=tenant.tenant_a, run_id=started.id, stage="parse_artifacts"
    )
    assert parse_dto.status == "completed"

    doc_res = execute_extract_documents_stage(
        session_factory=factory,
        artifact_store=store,
        settings=cfg_on,
        tenant_id=tenant.tenant_a,
        run_id=started.id,
        input_hash="h-vision",
        llm_provider=_ScriptedVisionStageProvider(),
    )
    assert doc_res.outcome.value == "completed"

    with tenant_session(factory, tenant.tenant_a) as session:
        run_row = RunRepository(session).get_run(started.id)
        assert run_row is not None and run_row.result_version_id is not None
        ver_id = run_row.result_version_id

        nodes = list(session.scalars(select(NodeORM).where(NodeORM.version_id == ver_id)).all())
        assert {n.name for n in nodes} >= {"AI Intake Service", "Telemetry Lake"}

        facts = list(session.scalars(select(FactORM).where(FactORM.version_id == ver_id)).all())
        assert facts
        assert all(float(f.confidence) <= 0.5 for f in facts)
        assert all(f.status.value != "confirmed" for f in facts)

        calls = list(
            session.scalars(
                select(LLMCallORM).where(
                    LLMCallORM.run_id == started.id,
                    LLMCallORM.prompt_id == "P-DIAGRAM-VISION",
                )
            ).all()
        )
        assert len(calls) == 2

    gate_queue = GateService(session_factory=factory, settings=cfg_on).get_gate_queue(
        tenant_id=tenant.tenant_a,
        version_id=ver_id,
    )
    assert gate_queue.is_confirmed is False
    assert gate_queue.open_count >= 2
    assert any(item.fact is not None and item.fact.confidence <= 0.5 for item in gate_queue.items)
