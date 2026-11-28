"""Step 16 integration tests: contextual reasoning + abuse case + merge + deterministic-only.

Requirements: FR-T-2, FR-T-3, FR-T-4, FR-T-5, FR-V-7.
"""

from __future__ import annotations

import json
import os
import uuid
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
from tmp.core.llm.orm import LLMCallORM
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import FactStatus, Layer, Role, SourceType
from tmp.core.model.orm import (
    EvidenceORM,
    RunORM,
    ThreatFactORM,
    ThreatORM,
    ThreatTagORM,
    ThreatTargetORM,
)
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_project import ProjectRepository, RunRepository
from tmp.core.model.repositories import UserRepository
from tmp.core.model.service import ModelService
from tmp.engine.stage import execute_threat_generation_stage


class _MultiPromptStubProvider:
    def complete(self, request: ProviderRequest) -> ProviderResponse:
        if request.prompt_id == "P-THREAT-CONTEXT":
            # Pull supplied fact_ids dynamically from user prompt or return empty when no match
            import re

            uuid_matches = re.findall(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                request.user_prompt,
            )
            fact_ref = uuid_matches[-1] if uuid_matches else ""
            payload = {
                "candidate_decisions": [],
                "new_threats": [
                    {
                        "title": "BOLA / IDOR on order lookup",
                        "scenario": "Context pass: user modifies order_id to read peer order.",
                        "weakness_class": "broken_object_level_authorization",
                        "attack_vector": "parameter_tampering",
                        "target_ref": "app.http_endpoint:GET /orders/{order_id}",
                        "layer": "identity_access",
                        "tags": [{"scheme": "CAPEC", "code": "CAPEC-1"}],
                        "fact_ids": [fact_ref] if fact_ref else [],
                        "evidence_ids": ["E1"] if '<data id="E1"' in request.user_prompt else [],
                        "confidence": 0.9,
                    }
                ],
            }
            return ProviderResponse(
                content=json.dumps(payload), tokens_in=150, tokens_out=90, cost_usd=0.002
            )

        if request.prompt_id == "P-ABUSE-CASE":
            import re

            uuid_matches = re.findall(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                request.user_prompt,
            )
            fact_ref = uuid_matches[-1] if uuid_matches else ""
            payload = {
                "abuse_cases": [
                    {
                        "rule_id": "BR-1",
                        "title": "Refund replayed twice on same order",
                        "scenario_steps": ["Send two concurrent POST /refund requests"],
                        "violated_invariant": "An order cannot be refunded twice",
                        "target_ref": "app.http_endpoint:GET /orders/{order_id}",
                        "fact_ids": [fact_ref] if fact_ref else [],
                        "evidence_ids": [],
                        "needs_verification": True,
                        "confidence": 0.7,
                    }
                ]
            }
            return ProviderResponse(
                content=json.dumps(payload), tokens_in=110, tokens_out=70, cost_usd=0.0015
            )
        return ProviderResponse(content="{}")


def _settings_for(postgres_url: str, tmp_dir: Path, *, with_llm: bool) -> AppSettings:
    base = load_settings()
    llm_cfg = LLMSettings(
        redaction_required=True,
        log_mode="metadata_only",
        llm_confidence_cap=0.8,
        vision_confidence_cap=0.5,
        providers=[{"name": "primary", "kind": "openai_compatible"}] if with_llm else [],
        job_classes={},
    )
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_dir / "artifacts").as_uri(),
            "llm": llm_cfg,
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


def _seed_model_version(
    *,
    factory: object,
    tenant_id: uuid.UUID,
    business_rules: list[str],
    skip_gate: bool,
) -> tuple[uuid.UUID, uuid.UUID]:
    from sqlalchemy.orm import sessionmaker

    assert isinstance(factory, sessionmaker)
    with tenant_session(factory, tenant_id) as session:
        user = UserRepository(session).create_user(
            email=f"eng-{uuid.uuid4().hex[:6]}@alpha.example",
            name="Engineer",
            password_hash=hash_password("pw-eng-1234"),
            role=Role.ANALYST,
        )
        proj = ProjectRepository(session).create_project(
            kind="application",
            name=f"threat-gen-{uuid.uuid4().hex[:6]}",
            scope={"approach": "code"},
            created_by=user.id,
        )
        proj.methodology = "stride"
        proj.taxonomies = ["STRIDE", "OWASP-API", "CWE"]
        proj.business_rules = business_rules
        session.flush()
        run = RunRepository(session).create_run(
            project_id=proj.id,
            approach="code",
            config={"unconfirmed_model": skip_gate},
            created_by=user.id,
        )
        svc = ModelService(session)
        version = svc.create_version(project_id=proj.id, run_id=run.id, label="gate-ready")
        run.result_version_id = version.id

        comp = svc.upsert_node(
            version_id=version.id,
            node_type="component",
            identity="orders-api",
            name="orders-api",
            layer=Layer.DESIGN_CODE,
            evidence=[
                EvidenceInput(kind="file", ref="app/orders.py", excerpt_redacted="app = FastAPI()")
            ],
        )
        ep = svc.upsert_node(
            version_id=version.id,
            node_type="app.http_endpoint",
            identity="GET /orders/{order_id}",
            name="GET /orders/{order_id}",
            parent_node_id=comp.id,
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app/orders.py",
                    range={"start_line": 12, "end_line": 22},
                    excerpt_redacted=(
                        "@app.get('/orders/{order_id}')\ndef get_order(order_id): ..."
                    ),
                )
            ],
        )
        svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="deploy.exposure",
            value="internet",
            source_type=SourceType.DETERMINISTIC,
            confidence=0.95,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="file", ref="app/orders.py")],
        )
        svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="input.object_id_param",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.90,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="file", ref="app/orders.py")],
        )
        svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="authz.object_level_check",
            value={"unknown": True},
            source_type=SourceType.DETERMINISTIC,
            confidence=0.35,
            status=FactStatus.UNKNOWN,
            evidence=[],
            searched=["ownership_check"],
        )
        version.is_confirmed = not skip_gate
        session.commit()
        return run.id, version.id


def test_FR_T_2_T_5_threat_generation_with_stub_llm_and_deterministic_fallback(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-T-2..5: Contextual reasoning + abuse cases + merged tags + deterministic fallback."""
    factory = create_session_factory(migrated_engine)
    db_url = migrated_engine.url.render_as_string(hide_password=False)

    # 1. Run with stub LLM + unconfirmed model (skip_gate=True)
    settings_llm = _settings_for(db_url, tmp_path / "llm", with_llm=True)
    run1_id, ver1_id = _seed_model_version(
        factory=factory,
        tenant_id=tenant.tenant_a,
        business_rules=["An order cannot be refunded twice"],
        skip_gate=True,
    )
    res1 = execute_threat_generation_stage(
        session_factory=factory,
        settings=settings_llm,
        tenant_id=tenant.tenant_a,
        run_id=run1_id,
        input_hash="hash-step16-1",
        provider=_MultiPromptStubProvider(),
    )
    assert res1.outcome.value == "completed"
    assert res1.counts["threats_total"] >= 2
    assert res1.tokens_in > 0

    with tenant_session(factory, tenant.tenant_a) as session:
        threats = list(
            session.scalars(select(ThreatORM).where(ThreatORM.version_id == ver1_id)).all()
        )
        assert threats
        assert all(t.unconfirmed_model is True for t in threats)
        bola_rows = [t for t in threats if t.weakness_class == "broken_object_level_authorization"]
        # Duplicate canonical key from API-BOLA-001 rule + P-THREAT-CONTEXT merged into 1 row!
        assert len(bola_rows) == 1
        bola = bola_rows[0]
        tags = list(
            session.scalars(select(ThreatTagORM).where(ThreatTagORM.threat_id == bola.id)).all()
        )
        assert {("OWASP-API", "API1"), ("CAPEC", "CAPEC-1")} <= {
            (tg.scheme, tg.code) for tg in tags
        }
        assert session.scalars(select(EvidenceORM).where(EvidenceORM.owner_id == bola.id)).all()
        assert session.scalars(
            select(ThreatTargetORM).where(ThreatTargetORM.threat_id == bola.id)
        ).all()
        assert session.scalars(
            select(ThreatFactORM).where(ThreatFactORM.threat_id == bola.id)
        ).all()
        assert session.scalars(select(LLMCallORM).where(LLMCallORM.run_id == run1_id)).all()
        r1 = session.scalar(select(RunORM).where(RunORM.id == run1_id))
        assert r1 is not None and r1.config.get("rule_pack_hash")

    # 2. Deterministic-only mode (no LLM configured) still yields rule-based merged threats
    settings_det = _settings_for(db_url, tmp_path / "det", with_llm=False)
    run2_id, ver2_id = _seed_model_version(
        factory=factory,
        tenant_id=tenant.tenant_a,
        business_rules=["An order cannot be refunded twice"],
        skip_gate=False,
    )
    res2 = execute_threat_generation_stage(
        session_factory=factory,
        settings=settings_det,
        tenant_id=tenant.tenant_a,
        run_id=run2_id,
        input_hash="hash-step16-2",
        provider=None,
    )
    assert res2.outcome.value == "completed"
    assert res2.counts["deterministic_candidates"] >= 1
    assert res2.counts["threats_total"] >= 1
    assert "llm_unavailable_deterministic_only" in res2.warnings

    with tenant_session(factory, tenant.tenant_a) as session:
        threats2 = list(
            session.scalars(select(ThreatORM).where(ThreatORM.version_id == ver2_id)).all()
        )
        assert any(t.weakness_class == "broken_object_level_authorization" for t in threats2)
        assert all(t.unconfirmed_model is False for t in threats2)

    # 3. Runtime ServiceUnavailableError from LLM provider degrades to deterministic-only cleanly
    from tmp.core.common.exceptions import ServiceUnavailableError

    class _DownProvider:
        def complete(self, request: ProviderRequest) -> ProviderResponse:
            _ = request
            raise ServiceUnavailableError("upstream timeout")

    res3 = execute_threat_generation_stage(
        session_factory=factory,
        settings=settings_llm,
        tenant_id=tenant.tenant_a,
        run_id=run2_id,
        input_hash="hash-step16-3",
        provider=_DownProvider(),
    )
    assert res3.outcome.value == "completed"
    assert "llm_unavailable_deterministic_only" in res3.warnings

    # 4. Run without materialized model version skips cleanly without error
    with tenant_session(factory, tenant.tenant_a) as session:
        proj_id = session.scalar(select(RunORM.project_id).where(RunORM.id == run2_id))
        assert proj_id is not None
        empty_run = RunRepository(session).create_run(
            project_id=proj_id, approach="code", config={}
        )
        session.commit()
        empty_run_id = empty_run.id
    res_empty = execute_threat_generation_stage(
        session_factory=factory,
        settings=settings_det,
        tenant_id=tenant.tenant_a,
        run_id=empty_run_id,
        input_hash="hash-step16-empty",
    )
    assert res_empty.counts["threats_total"] == 0
