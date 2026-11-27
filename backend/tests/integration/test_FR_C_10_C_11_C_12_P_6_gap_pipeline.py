"""Step 13 integration tests: gap_fill, assemble (coverage report), and gap_questions stages.

Requirements: FR-C-10, FR-C-11, FR-C-12, FR-P-6, FR-L-6, FR-L-8, FR-M-2, FR-M-5.
"""

from __future__ import annotations

import io
import json
import os
import uuid
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    BudgetSettings,
    IngestLimits,
    LLMJobClassConfig,
    LLMSettings,
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.llm.orm import LLMCallORM
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.auth import hash_password
from tmp.core.model.entities import Edge, Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import Role, SourceType
from tmp.core.model.orm import EdgeORM, EvidenceORM, FactORM, NodeORM, RunORM
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.core.model.repositories import UserRepository
from tmp.core.model.validator import validate_model_consistency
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
from tmp.workers.dispatcher import InProcessStageDispatcher


class _PipelineStubProvider:
    """Deterministic LLM stub answering P-EXTRACT-SLICE and P-GAP-QUESTIONS."""

    def __init__(self) -> None:
        self.prompts_seen: list[str] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.prompts_seen.append(request.prompt_id)
        if request.prompt_id == "P-EXTRACT-SLICE":
            if "authz.object_level_check" in request.user_prompt:
                return ProviderResponse(
                    content=json.dumps(
                        {
                            "fact_key": "authz.object_level_check",
                            "value": False,
                            "evidence_ids": ["E1"],
                            "confidence": 0.92,
                            "searched": ["ownership_helper", "service_layer"],
                            "rationale": "Handler fetches order by ID without owner check.",
                        }
                    ),
                    tokens_in=60,
                    tokens_out=22,
                    cost_usd=0.002,
                )
            if "authn.required" in request.user_prompt:
                return ProviderResponse(
                    content=json.dumps(
                        {
                            "fact_key": "authn.required",
                            "value": False,
                            "evidence_ids": ["E1"],
                            "confidence": 0.85,
                            "searched": ["fastapi_depends", "auth_middleware"],
                            "rationale": "Webhook endpoint defines no auth dependency.",
                        }
                    ),
                    tokens_in=50,
                    tokens_out=18,
                    cost_usd=0.002,
                )
            return ProviderResponse(
                content=json.dumps(
                    {
                        "fact_key": "input.validation",
                        "value": {"unknown": True},
                        "evidence_ids": ["E1"],
                        "confidence": 0.4,
                        "searched": ["pydantic_params"],
                        "rationale": "Input validation unclear from slice.",
                    }
                ),
                tokens_in=40,
                tokens_out=16,
                cost_usd=0.001,
            )

        # P-GAP-QUESTIONS
        items: list[dict[str, object]] = []
        if "rate_limit.present" in request.user_prompt:
            items.append(
                {
                    "id": "q-rate",
                    "text": "Is rate limiting configured for external API endpoints?",
                    "answer_type": "boolean",
                    "choices": [],
                    "maps_to_fact_key": "rate_limit.present",
                    "subject": "app.http_endpoint:GET /orders/{order_id}",
                }
            )
        if "input.validation" in request.user_prompt and not items:
            items.append(
                {
                    "id": "q-val",
                    "text": "Are incoming payloads schema-validated at the API boundary?",
                    "answer_type": "choice",
                    "choices": ["schema", "ad_hoc", "none"],
                    "maps_to_fact_key": "input.validation",
                    "subject": "app.http_endpoint:GET /orders/{order_id}",
                }
            )
        return ProviderResponse(
            content=json.dumps({"questions": items}),
            tokens_in=45,
            tokens_out=25,
            cost_usd=0.002,
        )


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _test_settings(postgres_url: str, tmp_dir: Path, *, with_llm: bool = True) -> AppSettings:
    base = load_settings()
    providers = (
        [
            {
                "name": "primary",
                "kind": "openai_compatible",
                "api_base": "http://localhost:11434/v1",
                "redaction_required": True,
            }
        ]
        if with_llm
        else []
    )
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_dir / "artifacts").as_uri(),
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                providers=providers,
                job_classes={
                    "extraction": LLMJobClassConfig(
                        provider="primary",
                        model="stub-small",
                        max_tokens=2000,
                        temperature=0.0,
                    )
                },
            ),
            "budgets": BudgetSettings(run_token_budget=200000, run_cost_budget_usd=5.0),
            "ingest_limits": IngestLimits(
                max_size_mb=2,
                max_files=100,
                max_depth=6,
                timeout_seconds=30,
                max_binary_blob_bytes=1024,
                max_zip_compression_ratio=50,
                workspace_root=str(tmp_dir / "workspaces"),
            ),
            "auth": AuthSettings(
                cookie_secure=False,
                session_ttl_seconds=3600,
                secret_key=os.urandom(32).hex(),
            ),
            "rate_limits": RateLimitSettings(
                login_max_attempts=50,
                login_window_seconds=60,
                upload_max_requests=50,
            ),
        }
    )


def test_FR_C_10_C_11_C_12_P_6_gap_fill_assemble_coverage_and_questions(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-C-10..12, FR-P-6: Full pre-gate pipeline resolves slices, coverage, and questions."""
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        UserRepository(session).create_user(
            email="gap@alpha.example",
            name="analyst",
            password_hash=hash_password("pw-gap-1234"),
            role=Role.ANALYST,
        )
        session.commit()

    db_url = migrated_engine.url.render_as_string(hide_password=False)
    settings = _test_settings(db_url, tmp_path, with_llm=True)
    app = create_app(settings)
    app.state.runtime.run_service.set_dispatcher(InProcessStageDispatcher(auto_run=False))
    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)

    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "gap@alpha.example", "password": "pw-gap-1234"},
    )
    csrf = login.cookies["tmp_csrf"]
    proj_id = client.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf},
        json={"kind": "application", "name": "gap-svc", "approach": "code"},
    ).json()["id"]

    repo_zip = _make_zip_bytes(
        {
            "requirements.txt": b"fastapi==0.115.0\n",
            "app/main.py": (
                b"from fastapi import FastAPI\n"
                b"app = FastAPI()\n"
                b"@app.get('/orders/{order_id}')\n"
                b"def get_order(order_id: str):\n"
                b"    return {'id': order_id}\n"
                b"@app.post('/webhook')\n"
                b"def webhook():\n"
                b"    return {'ok': True}\n"
            ),
            "routes.txt": b"GET /legacy/status status_handler\n",
            "Dockerfile": b"FROM python:3.12-slim\nUSER appuser\nEXPOSE 8000\n",
        }
    )

    up = client.post(
        f"/api/v1/projects/{proj_id}/inputs",
        headers={"X-CSRF-Token": csrf},
        data={"kind": "zip", "approach": "code"},
        files={"file": ("gap_repo.zip", repo_zip, "application/zip")},
    )
    assert up.status_code == 201
    run_id = uuid.UUID(
        client.post(
            f"/api/v1/projects/{proj_id}/runs",
            headers={"X-CSRF-Token": csrf},
            json={"approach": "code", "input_ids": [up.json()["id"]]},
        ).json()["run_id"]
    )

    run_svc = app.state.runtime.run_service
    stub = _PipelineStubProvider()

    for stage_name, fn in (
        (
            "acquire",
            lambda _s, ih: execute_acquire_stage(
                session_factory=factory,
                artifact_store=store,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
        (
            "inventory",
            lambda _s, ih: execute_inventory_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
        (
            "adapters",
            lambda _s, ih: execute_adapters_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
        (
            "security_facts",
            lambda _s, ih: execute_security_facts_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
        (
            "deployment_artifacts",
            lambda _s, ih: execute_deployment_artifacts_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
        (
            "gap_fill",
            lambda _s, ih: execute_gap_fill_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
                llm_provider=stub,
            ),
        ),
        (
            "assemble",
            lambda _s, ih: execute_assemble_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
        (
            "gap_questions",
            lambda _s, ih: execute_gap_questions_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
                llm_provider=stub,
            ),
        ),
    ):
        stage_res = run_svc.execute_stage(
            tenant_id=tenant.tenant_a,
            run_id=run_id,
            stage=stage_name,
            handler=fn,
        )
        assert stage_res.status == "completed"

    assert "P-EXTRACT-SLICE" in stub.prompts_seen
    assert "P-GAP-QUESTIONS" in stub.prompts_seen

    cov_resp = client.get(f"/api/v1/runs/{run_id}/coverage-report")
    assert cov_resp.status_code == 200
    cov = cov_resp.json()
    assert cov["total_entry_points"] == 4
    pct_sum = round(
        cov["adapter_pct"] + cov["generic_pct"] + cov["llm_pct"] + cov["unresolved_pct"],
        4,
    )
    assert pct_sum == 100.0
    assert cov["adapter_pct"] > 0.0
    assert cov["generic_pct"] > 0.0

    # Verify DB provenance, confidence cap <= 0.8 on LLM facts, LLMCallORM accounting, consistency
    with tenant_session(factory, tenant.tenant_a) as session:
        run_row = session.scalar(select(RunORM).where(RunORM.id == run_id))
        assert run_row is not None and run_row.result_version_id is not None
        assert run_row.tokens_in > 0 and run_row.tokens_out > 0
        ver_id = run_row.result_version_id

        llm_calls = list(
            session.scalars(select(LLMCallORM).where(LLMCallORM.run_id == run_id)).all()
        )
        assert len(llm_calls) >= 2
        assert {c.prompt_id for c in llm_calls} >= {"P-EXTRACT-SLICE", "P-GAP-QUESTIONS"}

        node_orms = list(session.scalars(select(NodeORM).where(NodeORM.version_id == ver_id)).all())
        edge_orms = list(session.scalars(select(EdgeORM).where(EdgeORM.version_id == ver_id)).all())
        fact_orms = list(session.scalars(select(FactORM).where(FactORM.version_id == ver_id)).all())
        ev_rows = list(
            session.scalars(
                select(EvidenceORM).where(
                    EvidenceORM.owner_kind == "fact",
                    EvidenceORM.owner_id.in_([f.id for f in fact_orms]),
                )
            ).all()
        )
        llm_facts = [f for f in fact_orms if f.source_type == SourceType.LLM]
        assert llm_facts
        for lf in llm_facts:
            assert float(lf.confidence) <= 0.8
            if lf.value is False:
                assert lf.searched

        ev_by_fact: dict[uuid.UUID, list[EvidenceInput]] = {}
        for row in ev_rows:
            kind_lit: EvidenceKind = row.kind  # type: ignore[assignment]
            ev_by_fact.setdefault(row.owner_id, []).append(
                EvidenceInput(
                    kind=kind_lit,
                    ref=row.ref,
                    range=row.range,
                    input_id=row.input_id,
                    content_hash=row.content_hash,
                    excerpt_redacted=row.excerpt_redacted,
                )
            )
        report = validate_model_consistency(
            nodes=[
                Node(
                    id=n.id,
                    version_id=n.version_id,
                    stable_key=n.stable_key,
                    type=n.type,
                    name=n.name,
                    parent_node_id=n.parent_node_id,
                    attrs=dict(n.attrs),
                    content_hash=n.content_hash,
                    layer=n.layer,
                )
                for n in node_orms
            ],
            edges=[
                Edge(
                    id=e.id,
                    version_id=e.version_id,
                    stable_key=e.stable_key,
                    type=e.type,
                    src_node_id=e.src_node_id,
                    dst_node_id=e.dst_node_id,
                    attrs=dict(e.attrs),
                    content_hash=e.content_hash,
                )
                for e in edge_orms
            ],
            facts=[
                Fact(
                    id=f.id,
                    version_id=f.version_id,
                    subject_kind=f.subject_kind,  # type: ignore[arg-type]
                    subject_id=f.subject_id,
                    key=f.key,
                    value=f.value,
                    layer=f.layer,
                    locked=f.locked,
                    provenance=ProvenanceEnvelope(
                        source=ProvenanceSource(
                            type=f.source_type,
                            extractor=f.extractor,
                            extractor_version=f.extractor_version,
                        ),
                        evidence=ev_by_fact.get(f.id, []),
                        confidence=float(f.confidence),
                        status=f.status,
                        searched=f.searched,
                    ),
                )
                for f in fact_orms
            ],
        )
        assert report.valid is True, f"Violations: {report.violations}"

    # Verify P-GAP-QUESTIONS created an answerable question mapped to a node fact
    open_qs = client.get(f"/api/v1/projects/{proj_id}/questions?status=open").json()["items"]
    assert any(q["maps_to_fact_key"] == "rate_limit.present" for q in open_qs)
    rate_q = next(q for q in open_qs if q["maps_to_fact_key"] == "rate_limit.present")
    ans_resp = client.post(
        f"/api/v1/projects/{proj_id}/questions/{rate_q['id']}/answer",
        headers={"X-CSRF-Token": csrf},
        json={"answer": False},
    )
    assert ans_resp.status_code == 200

    # Verify rules-only (no LLM provider) cleanly marks gap_fill blocked_llm while assemble passes
    no_llm_settings = _test_settings(db_url, tmp_path, with_llm=False)
    app2 = create_app(no_llm_settings)
    app2.state.runtime.run_service.set_dispatcher(InProcessStageDispatcher(auto_run=False))
    run2_id = uuid.UUID(
        client.post(
            f"/api/v1/projects/{proj_id}/runs",
            headers={"X-CSRF-Token": csrf},
            json={"approach": "code", "input_ids": [up.json()["id"]]},
        ).json()["run_id"]
    )
    run2_svc = app2.state.runtime.run_service
    for st_name, fn2 in (
        (
            "acquire",
            lambda _s, ih: execute_acquire_stage(
                session_factory=factory,
                artifact_store=store,
                settings=no_llm_settings,
                tenant_id=tenant.tenant_a,
                run_id=run2_id,
                input_hash=ih,
            ),
        ),
        (
            "inventory",
            lambda _s, ih: execute_inventory_stage(
                session_factory=factory,
                settings=no_llm_settings,
                tenant_id=tenant.tenant_a,
                run_id=run2_id,
                input_hash=ih,
            ),
        ),
        (
            "adapters",
            lambda _s, ih: execute_adapters_stage(
                session_factory=factory,
                settings=no_llm_settings,
                tenant_id=tenant.tenant_a,
                run_id=run2_id,
                input_hash=ih,
            ),
        ),
        (
            "security_facts",
            lambda _s, ih: execute_security_facts_stage(
                session_factory=factory,
                settings=no_llm_settings,
                tenant_id=tenant.tenant_a,
                run_id=run2_id,
                input_hash=ih,
            ),
        ),
        (
            "deployment_artifacts",
            lambda _s, ih: execute_deployment_artifacts_stage(
                session_factory=factory,
                settings=no_llm_settings,
                tenant_id=tenant.tenant_a,
                run_id=run2_id,
                input_hash=ih,
            ),
        ),
        (
            "gap_fill",
            lambda _s, ih: execute_gap_fill_stage(
                session_factory=factory,
                settings=no_llm_settings,
                tenant_id=tenant.tenant_a,
                run_id=run2_id,
                input_hash=ih,
            ),
        ),
        (
            "assemble",
            lambda _s, ih: execute_assemble_stage(
                session_factory=factory,
                settings=no_llm_settings,
                tenant_id=tenant.tenant_a,
                run_id=run2_id,
                input_hash=ih,
            ),
        ),
        (
            "gap_questions",
            lambda _s, ih: execute_gap_questions_stage(
                session_factory=factory,
                settings=no_llm_settings,
                tenant_id=tenant.tenant_a,
                run_id=run2_id,
                input_hash=ih,
            ),
        ),
    ):
        out_stage = run2_svc.execute_stage(
            tenant_id=tenant.tenant_a,
            run_id=run2_id,
            stage=st_name,
            handler=fn2,
        )
        if st_name in {"gap_fill", "gap_questions"}:
            assert out_stage.status == "blocked_llm"
        else:
            assert out_stage.status == "completed"
