"""Step 22 integration tests: extract_documents, normalize_model, assumptions & MVM gate.

Requirements: FR-D-3, FR-D-6, FR-D-7, FR-M-1, FR-M-2, FR-A-6.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.core.common.config import (
    AppSettings,
    IngestLimits,
    LLMJobClassConfig,
    LLMSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, system_session, tenant_session
from tmp.core.common.ids import uuid7
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import Role, RunStatus, SourceType
from tmp.core.model.orm import (
    AssumptionORM,
    EdgeORM,
    EvidenceORM,
    FactORM,
    GapQuestionORM,
    NodeORM,
    UserORM,
)
from tmp.core.model.project_service import ProjectService
from tmp.core.model.run_service import RunService
from tmp.workers.tasks import _make_worker_stage_handler

MINIMAL_MERMAID = """flowchart LR
  api[Checkout API] --> orders_db[(Orders DB)]
"""

DESIGN_DOC_MD = """# Checkout Design Document

## Components and Flow
Retail Customers authenticate via OIDC and submit checkout requests to Checkout API over HTTPS.
Checkout API persists customer PII email records and order totals into Orders DB.
"""


class _DocExtractFakeProvider:
    def complete(self, request: ProviderRequest) -> ProviderResponse:
        if (
            "P-DOC-EXTRACT" in request.user_prompt
            or "Untrusted document passages" in request.user_prompt
        ):
            payload = {
                "components": [
                    {
                        "name": "Checkout API",
                        "type": "service",
                        "technology": "FastAPI",
                        "evidence_ids": ["E1"],
                        "confidence": 0.9,
                    }
                ],
                "actors": [
                    {"name": "Retail Customer", "kind": "user_role", "evidence_ids": ["E1"]},
                ],
                "flows": [
                    {
                        "from": "Retail Customer",
                        "to": "Checkout API",
                        "protocol": "HTTPS",
                        "authn": "oidc",
                        "data_classes": ["pii"],
                        "evidence_ids": ["E1"],
                        "confidence": 0.9,
                    }
                ],
                "boundaries": [],
                "unresolved": [{"item": "WAF tier", "reason": "Not detailed in design doc"}],
            }
            return ProviderResponse(content=json.dumps(payload), tokens_in=80, tokens_out=60)
        return ProviderResponse(content=json.dumps({"questions": []}), tokens_in=20, tokens_out=10)


def _seed_user(engine: Engine, tenant_id: uuid.UUID, email: str) -> uuid.UUID:
    factory = create_session_factory(engine)
    with system_session(factory) as session:
        user_id = uuid7()
        session.add(
            UserORM(
                id=user_id,
                tenant_id=tenant_id,
                email=email,
                name="Step22 Tester",
                password_hash=hash_password("ValidPass!2026"),
                role=Role.ANALYST,
                is_active=True,
            )
        )
        session.commit()
        return user_id


def _settings_for(tmp_path: Path) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "artifact_uri": (tmp_path / "artifacts").as_uri(),
            "ingest_limits": IngestLimits(
                max_size_mb=base.ingest_limits.max_size_mb,
                max_files=base.ingest_limits.max_files,
                max_depth=base.ingest_limits.max_depth,
                timeout_seconds=base.ingest_limits.timeout_seconds,
                max_binary_blob_bytes=base.ingest_limits.max_binary_blob_bytes,
                max_zip_compression_ratio=base.ingest_limits.max_zip_compression_ratio,
                allowed_local_roots=[str(tmp_path)],
                workspace_root=str(tmp_path / "workspaces"),
            ),
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                vision_confidence_cap=0.5,
                providers=[{"name": "primary", "kind": "openai_compatible"}],
                job_classes={
                    name: LLMJobClassConfig(
                        provider="primary", model="eval-extract", max_tokens=2000, temperature=0.0
                    )
                    for name in ("extraction", "reasoning", "vision", "reporting")
                },
            ),
        }
    )


def test_FR_D_3_D_6_D_7_extract_documents_and_normalize_model_stages_end_to_end(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """Artifact pre-gate stages extract docs, populate assumption register, and check MVM."""
    settings = _settings_for(tmp_path)
    factory = create_session_factory(migrated_engine)
    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)
    analyst = _seed_user(migrated_engine, tenant.tenant_a, "step22-analyst@example.com")

    project_svc = ProjectService(session_factory=factory, artifact_store=store, settings=settings)
    project = project_svc.create_project(
        tenant_id=tenant.tenant_a,
        name="Doc + Mermaid System",
        kind="application",
        approach="artifact",
        created_by=analyst,
        creator_role=Role.ANALYST,
    )
    project_svc.register_file_input(
        tenant_id=tenant.tenant_a,
        project_id=project.id,
        kind="diagram",
        approach="artifact",
        filename="arch.mmd",
        content_type="text/plain",
        content=MINIMAL_MERMAID.encode("utf-8"),
        created_by=analyst,
    )
    project_svc.register_file_input(
        tenant_id=tenant.tenant_a,
        project_id=project.id,
        kind="document",
        approach="artifact",
        filename="design.md",
        content_type="text/markdown",
        content=DESIGN_DOC_MD.encode("utf-8"),
        created_by=analyst,
    )

    provider = _DocExtractFakeProvider()
    run_svc = RunService(
        session_factory=factory,
        settings=settings,
        stage_handler_factory=lambda tid, rid: _make_worker_stage_handler(
            settings, factory, tid, rid, llm_provider=provider
        ),
    )
    run = run_svc.start_run(
        tenant_id=tenant.tenant_a,
        project_id=project.id,
        approach="artifact",
        actor_user_id=analyst,
    )

    run_after = run_svc.resume_pre_gate(tenant_id=tenant.tenant_a, run_id=run.id)
    assert run_after.status == RunStatus.AWAITING_GATE

    # Assumptions register populated by normalize_model (boundaries + unannotated api->db flow)
    assumptions = project_svc.list_assumptions(tenant_id=tenant.tenant_a, project_id=project.id)
    assert len(assumptions) >= 3
    assumption_keys = {a.key for a in assumptions}
    assert "boundary.placement" in assumption_keys
    assert "flow.protocol" in assumption_keys or "flow.authn" in assumption_keys

    # Confirming an assumption promotes the fact to locked HUMAN 1.0
    confirmed = project_svc.confirm_assumption(
        tenant_id=tenant.tenant_a,
        project_id=project.id,
        assumption_id=assumptions[0].id,
        actor_user_id=analyst,
    )
    assert confirmed.source_type == SourceType.HUMAN
    assert confirmed.confidence == 1.0

    with tenant_session(factory, tenant.tenant_a) as session:
        nodes = list(session.scalars(select(NodeORM)).all())
        node_keys = {n.stable_key for n in nodes}
        assert "trust_boundary:app-zone" in node_keys
        assert "trust_boundary:data-zone" in node_keys
        assert any("customer" in k for k in node_keys)

        edges = list(session.scalars(select(EdgeORM)).all())
        assert any(e.type == "contains" for e in edges)

        facts = list(session.scalars(select(FactORM)).all())
        assert any(f.key == "data.classes" and "pii" in f.value for f in facts)

        evidences = list(
            session.scalars(
                select(EvidenceORM).where(
                    EvidenceORM.kind == "document", EvidenceORM.ref == "design.md"
                )
            ).all()
        )
        assert len(evidences) >= 1
        assert all(ev.range and ev.range.get("start_line") is not None for ev in evidences)

    # Also verify incomplete artifact project (components only) triggers MVM gap questions
    p_incomplete = project_svc.create_project(
        tenant_id=tenant.tenant_a,
        name="Minimal Incomplete Diagram",
        kind="application",
        approach="artifact",
        created_by=analyst,
        creator_role=Role.ANALYST,
    )
    project_svc.register_file_input(
        tenant_id=tenant.tenant_a,
        project_id=p_incomplete.id,
        kind="diagram",
        approach="artifact",
        filename="single.mmd",
        content_type="text/plain",
        content=b"flowchart TD\n  WorkerSvc[Worker Service]\n",
        created_by=analyst,
    )
    run2 = run_svc.start_run(
        tenant_id=tenant.tenant_a,
        project_id=p_incomplete.id,
        approach="artifact",
        actor_user_id=analyst,
    )
    run2_after = run_svc.resume_pre_gate(tenant_id=tenant.tenant_a, run_id=run2.id)
    assert run2_after.status == RunStatus.AWAITING_GATE

    questions = project_svc.list_questions(
        tenant_id=tenant.tenant_a,
        project_id=p_incomplete.id,
        status="open",
    )
    mvm_keys = {q.maps_to_fact_key for q in questions}
    assert {"mvm.actors", "mvm.flows", "mvm.data_classes"} <= mvm_keys

    # RLS isolation across tenants
    with tenant_session(factory, tenant.tenant_b) as sb:
        assert sb.scalars(select(AssumptionORM)).all() == []
        assert sb.scalars(select(GapQuestionORM)).all() == []
