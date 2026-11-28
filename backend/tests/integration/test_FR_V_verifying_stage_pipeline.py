"""Step 17 integration tests: PostgreSQL verification stage, evidence resolution, gate items.

Requirements: FR-V-1, FR-V-2, FR-V-3, FR-V-6, FR-V-7.
"""

from __future__ import annotations

import io
import json
import os
import uuid
import zipfile
from pathlib import Path

from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    LLMSettings,
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.ids import uuid7
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.llm.orm import LLMCallORM
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import FactStatus, Layer, Role, SourceType, ThreatState, VerificationState
from tmp.core.model.orm import (
    GateItemORM,
    InputORM,
    RunInputORM,
    RunORM,
    ThreatORM,
)
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_project import ProjectRepository, RunRepository
from tmp.core.model.repos_threat import ThreatRepository
from tmp.core.model.repositories import UserRepository
from tmp.core.model.service import ModelService
from tmp.verification.stage import execute_verifying_stage


class _VerifyPromptStubProvider:
    def complete(self, request: ProviderRequest) -> ProviderResponse:
        assert request.prompt_id == "P-VERIFY-THREAT"
        prompt = request.user_prompt
        if "BOLA on order endpoint" in prompt:
            return ProviderResponse(
                content=json.dumps(
                    {
                        "conditions": [
                            {
                                "condition": "Order lookup lacks ownership verification",
                                "verdict": "yes",
                                "evidence_ids": ["E1"],
                                "quote_location": "E1:1-5",
                            }
                        ],
                        "overall": "verified",
                        "rationale": "Route reads order_id directly without tenant check.",
                    }
                ),
                tokens_in=120,
                tokens_out=60,
                cost_usd=0.001,
            )
        if "Unauthenticated gateway route" in prompt:
            return ProviderResponse(
                content=json.dumps(
                    {
                        "conditions": [
                            {
                                "condition": "Gateway exposes route publicly",
                                "verdict": "no",
                                "evidence_ids": ["E1"],
                                "quote_location": "E1:1-4",
                            }
                        ],
                        "overall": "contradicted",
                        "rationale": "auth_required=True guard is enforced on line 2.",
                    }
                ),
                tokens_in=100,
                tokens_out=55,
                cost_usd=0.001,
            )
        return ProviderResponse(
            content=json.dumps(
                {
                    "conditions": [
                        {
                            "condition": "Diagram node crosses boundary",
                            "verdict": "unknown",
                            "evidence_ids": ["E1"],
                            "quote_location": "E1:1-1",
                        }
                    ],
                    "overall": "plausible",
                    "rationale": "Diagram edge crosses trust boundary; downstream guard unclear.",
                }
            ),
            tokens_in=80,
            tokens_out=45,
            cost_usd=0.001,
        )


def _settings_for(postgres_url: str, tmp_dir: Path, *, with_llm: bool) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_dir / "artifacts").as_uri(),
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                vision_confidence_cap=0.5,
                providers=[{"name": "primary", "kind": "openai_compatible"}] if with_llm else [],
                job_classes={},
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


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "app/orders.py",
            "\n".join(
                [
                    "from fastapi import APIRouter",
                    "auth_required = True",
                    "router = APIRouter()",
                    "@router.get('/orders/{order_id}')",
                    "def get_order(order_id: str):",
                    "    return fetch_order(order_id)",
                    "",
                    "def health():",
                    "    return {'ok': True}",
                ]
            ),
        )
    return buf.getvalue()


def test_FR_V_1_V_2_V_3_V_6_V_7_verifying_stage_persists_states_gate_items_and_blocks_bad_lines(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-V-1..3, FR-V-6, FR-V-7: Verify evidence, gate items, min conf, and sanitization."""
    postgres_url = str(migrated_engine.url.render_as_string(hide_password=False))
    settings = _settings_for(postgres_url, tmp_path, with_llm=True)
    factory = create_session_factory(migrated_engine)
    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)
    stored_zip = store.put_bytes(tenant_id=tenant.tenant_a, content=_zip_bytes())

    with tenant_session(factory, tenant.tenant_a) as session:
        user = UserRepository(session).create_user(
            email=f"ver-{uuid.uuid4().hex[:6]}@alpha.example",
            name="VerifierTester",
            password_hash=hash_password("pw-ver-1234"),
            role=Role.ANALYST,
        )
        proj = ProjectRepository(session).create_project(
            kind="application",
            name=f"verify-proj-{uuid.uuid4().hex[:6]}",
            scope={"approach": "code"},
            created_by=user.id,
        )
        run = RunRepository(session).create_run(
            project_id=proj.id,
            approach="code",
            config={"unconfirmed_model": True},
            created_by=user.id,
        )
        inp = InputORM(
            id=uuid7(),
            tenant_id=tenant.tenant_a,
            project_id=proj.id,
            kind="zip",
            approach="code",
            sha256=stored_zip.sha256,
            size_bytes=stored_zip.size_bytes,
            storage_uri=stored_zip.storage_uri,
            meta={"filename": "orders.zip"},
            created_by=user.id,
        )
        session.add(inp)
        session.flush()
        session.add(
            RunInputORM(
                tenant_id=tenant.tenant_a,
                run_id=run.id,
                input_id=inp.id,
            )
        )

        svc = ModelService(session)
        version = svc.create_version(project_id=proj.id, run_id=run.id, label="v-verify")
        run.result_version_id = version.id

        ep = svc.upsert_node(
            version_id=version.id,
            node_type="app.http_endpoint",
            identity="GET /orders/{order_id}",
            name="GET /orders/{order_id}",
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app/orders.py",
                    range={"start_line": 4, "end_line": 6},
                    input_id=inp.id,
                    excerpt_redacted="def get_order(order_id: str): ...",
                )
            ],
        )
        f_high = svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="authz.object_level_check",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.85,
            status=FactStatus.CONFIRMED,
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/orders.py", range={"start_line": 4, "end_line": 6}
                )
            ],
            searched=["app/orders.py"],
        ).fact
        f_low = svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="data.classification",
            value="confidential",
            source_type=SourceType.DETERMINISTIC,
            confidence=0.55,
            status=FactStatus.PROPOSED,
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/orders.py", range={"start_line": 5, "end_line": 6}
                )
            ],
        ).fact

        trepo = ThreatRepository(session)
        # 1. Valid BOLA threat with injected <script> + synthetic secret + inflated confidence
        trepo.create_threat(
            project_id=proj.id,
            version_id=version.id,
            threat_key="t-valid-bola",
            title="BOLA on order endpoint <script>alert(1)</script>",
            scenario="Leak AKIAIOSFODNN7EXAMPLE_TEST when reading peer orders.",
            weakness_class="broken_object_level_authorization",
            layer=Layer.IDENTITY_ACCESS,
            state=ThreatState.PROPOSED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.95,
            target_links=[("node", ep.id)],
            fact_ids=[f_high.id, f_low.id],
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app/orders.py",
                    range={"start_line": 1, "end_line": 6},
                    input_id=inp.id,
                    excerpt_redacted="def get_order...",
                )
            ],
            unconfirmed_model=True,
        )
        # 2. Threat verifier contradicts -> needs_info + GateItemORM open
        trepo.create_threat(
            project_id=proj.id,
            version_id=version.id,
            threat_key="t-contradicted",
            title="Unauthenticated gateway route",
            scenario="Route has zero authentication.",
            layer=Layer.APIS_INTEGRATIONS,
            state=ThreatState.PROPOSED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.85,
            target_links=[("node", ep.id)],
            fact_ids=[f_high.id],
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app/orders.py",
                    range={"start_line": 1, "end_line": 5},
                    input_id=inp.id,
                    excerpt_redacted="auth_required = True",
                )
            ],
            unconfirmed_model=True,
        )
        # 3. Threat citing nonexistent line 900-910 -> blocked as needs_info without verifier
        trepo.create_threat(
            project_id=proj.id,
            version_id=version.id,
            threat_key="t-nonexistent-line",
            title="Hallucinated line threat",
            scenario="Cites line 900.",
            layer=Layer.DESIGN_CODE,
            state=ThreatState.PROPOSED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.90,
            target_links=[("node", ep.id)],
            fact_ids=[f_high.id],
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app/orders.py",
                    range={"start_line": 900, "end_line": 910},
                    input_id=inp.id,
                    excerpt_redacted="ghost line",
                )
            ],
            unconfirmed_model=True,
        )
        # 4. Valid diagram element threat -> plausible
        trepo.create_threat(
            project_id=proj.id,
            version_id=version.id,
            threat_key="t-diag-plausible",
            title="Cross-boundary call",
            scenario="Traffic flows from gateway to orders service.",
            layer=Layer.DESIGN_CODE,
            state=ThreatState.PROPOSED,
            verification=VerificationState.NEEDS_INFO,
            confidence=0.70,
            target_links=[("node", ep.id)],
            fact_ids=[f_high.id],
            evidence=[
                EvidenceInput(
                    kind="diagram",
                    ref="GET /orders/{order_id}",
                    excerpt_redacted="GET /orders/{order_id}",
                )
            ],
            unconfirmed_model=True,
        )
        session.commit()
        run_id = run.id
        ver_id = version.id

    res = execute_verifying_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="verify-hash-1",
        provider=_VerifyPromptStubProvider(),
        artifact_store=store,
    )
    assert res.counts["threats_checked"] == 4
    assert res.counts["blocked_invalid_evidence"] == 1
    assert res.counts["contradicted"] == 1
    assert res.counts["gate_items_opened"] == 1

    with tenant_session(factory, tenant.tenant_a) as session:
        by_key = {
            t.threat_key: t
            for t in session.scalars(select(ThreatORM).where(ThreatORM.version_id == ver_id)).all()
        }
        t_bola = by_key["t-valid-bola"]
        assert t_bola.verification == VerificationState.VERIFIED
        assert t_bola.state == ThreatState.VERIFIED
        assert float(t_bola.confidence) <= 0.55
        assert t_bola.unconfirmed_model is True
        assert "<script" not in t_bola.title.lower()
        assert "AKIAIOSFODNN7EXAMPLE_TEST" not in t_bola.scenario

        t_contra = by_key["t-contradicted"]
        assert t_contra.verification == VerificationState.NEEDS_INFO
        assert t_contra.state == ThreatState.NEEDS_INFO

        t_bad = by_key["t-nonexistent-line"]
        assert t_bad.verification == VerificationState.NEEDS_INFO
        assert t_bad.state == ThreatState.NEEDS_INFO

        t_diag = by_key["t-diag-plausible"]
        assert t_diag.verification == VerificationState.PLAUSIBLE

        gate_rows = list(
            session.scalars(select(GateItemORM).where(GateItemORM.version_id == ver_id)).all()
        )
        assert len(gate_rows) == 1
        assert gate_rows[0].state == "open"
        assert "verifier_contradicted:t-contradicted" in gate_rows[0].reason

        run_row = session.scalar(select(RunORM).where(RunORM.id == run_id))
        assert run_row is not None
        assert run_row.config["prompt_versions"]["P-VERIFY-THREAT"] == "v1"

        llm_calls = list(
            session.scalars(
                select(LLMCallORM).where(
                    LLMCallORM.run_id == run_id,
                    LLMCallORM.prompt_id == "P-VERIFY-THREAT",
                )
            ).all()
        )
        assert len(llm_calls) == 3  # blocked threat never called LLM

    # Re-running verifying stage does NOT create duplicate open gate items
    res2 = execute_verifying_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="verify-hash-2",
        provider=_VerifyPromptStubProvider(),
        artifact_store=store,
    )
    assert res2.counts["gate_items_opened"] == 0
    with tenant_session(factory, tenant.tenant_a) as session:
        assert (
            len(
                list(
                    session.scalars(
                        select(GateItemORM).where(GateItemORM.version_id == ver_id)
                    ).all()
                )
            )
            == 1
        )


def test_FR_V_verifying_stage_deterministic_fallback_without_llm(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-V-1, FR-V-3, FR-V-6: Verifying works deterministically without an LLM provider."""
    postgres_url = str(migrated_engine.url.render_as_string(hide_password=False))
    settings = _settings_for(postgres_url, tmp_path, with_llm=False)
    factory = create_session_factory(migrated_engine)
    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)
    stored_zip = store.put_bytes(tenant_id=tenant.tenant_a, content=_zip_bytes())

    with tenant_session(factory, tenant.tenant_a) as session:
        user = UserRepository(session).create_user(
            email=f"det-{uuid.uuid4().hex[:6]}@alpha.example",
            name="DetVerifier",
            password_hash=hash_password("pw-det-1234"),
            role=Role.ANALYST,
        )
        proj = ProjectRepository(session).create_project(
            kind="application",
            name=f"verify-det-{uuid.uuid4().hex[:6]}",
            scope={"approach": "code"},
            created_by=user.id,
        )
        run = RunRepository(session).create_run(
            project_id=proj.id,
            approach="code",
            config={},
            created_by=user.id,
        )
        inp = InputORM(
            id=uuid7(),
            tenant_id=tenant.tenant_a,
            project_id=proj.id,
            kind="zip",
            approach="code",
            sha256=stored_zip.sha256,
            size_bytes=stored_zip.size_bytes,
            storage_uri=stored_zip.storage_uri,
            meta={"filename": "orders.zip"},
            created_by=user.id,
        )
        session.add(inp)
        session.flush()
        session.add(RunInputORM(tenant_id=tenant.tenant_a, run_id=run.id, input_id=inp.id))
        svc = ModelService(session)
        version = svc.create_version(project_id=proj.id, run_id=run.id, label="det")
        run.result_version_id = version.id
        ep = svc.upsert_node(
            version_id=version.id,
            node_type="app.http_endpoint",
            identity="GET /orders/{order_id}",
            name="GET /orders/{order_id}",
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/orders.py", range={"start_line": 4, "end_line": 6}
                )
            ],
        )
        f_unk = svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="authz.object_level_check",
            value={"unknown": True},
            source_type=SourceType.DETERMINISTIC,
            confidence=0.25,
            status=FactStatus.UNKNOWN,
            evidence=[],
            searched=["app/orders.py"],
        ).fact
        ThreatRepository(session).create_threat(
            project_id=proj.id,
            version_id=version.id,
            threat_key="t-det-unk",
            title="Unknown supporting fact threat",
            scenario="Scenario",
            layer=Layer.IDENTITY_ACCESS,
            state=ThreatState.PROPOSED,
            verification=VerificationState.VERIFIED,
            confidence=0.90,
            target_links=[("node", ep.id)],
            fact_ids=[f_unk.id],
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app/orders.py",
                    range={"start_line": 4, "end_line": 6},
                    input_id=inp.id,
                )
            ],
        )
        session.commit()
        run_id = run.id
        ver_id = version.id

    res = execute_verifying_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="det-v-1",
        artifact_store=store,
    )
    assert "llm_unavailable_deterministic_only" in res.warnings
    with tenant_session(factory, tenant.tenant_a) as session:
        t = session.scalar(select(ThreatORM).where(ThreatORM.version_id == ver_id))
        assert t is not None
        assert float(t.confidence) <= 0.25
        assert t.verification == VerificationState.NEEDS_INFO
