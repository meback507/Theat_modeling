"""Step 23 integration tests: incremental refresh token savings, diff API & baseline selection.

Requirements: FR-M-4, FR-M-7, FR-R-4, FR-A-6.
Accept checks (11-BUILD-PLAN.md Step 23):
- Unchanged nodes are NOT re-sent to the LLM (verified via explicit token & prompt counters).
- Re-run produces diff matching fixture expectations (`GET /versions/{a}/diff/{b}`).
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    IngestLimits,
    LLMJobClassConfig,
    LLMSettings,
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, system_session, tenant_session
from tmp.core.common.ids import uuid7
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import (
    EdgeType,
    FactStatus,
    Layer,
    Role,
    Severity,
    SourceType,
    ThreatState,
    VerificationState,
)
from tmp.core.model.gate_service import GateService
from tmp.core.model.orm import RunORM, ThreatORM, UserORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_project import ProjectRepository
from tmp.core.model.repos_threat import ThreatRepository
from tmp.core.model.service import ModelService
from tmp.engine.incremental import prepare_incremental_refresh
from tmp.engine.scoring import execute_scoring_stage
from tmp.engine.stage import execute_threat_generation_stage
from tmp.verification.stage import execute_verifying_stage


class _CountingLLMProvider:
    """Deterministic fake provider recording every prompt and token usage."""

    def __init__(self) -> None:
        self.calls: list[ProviderRequest] = []
        self.total_tokens_in = 0
        self.total_tokens_out = 0

    def _reply(self, req: ProviderRequest) -> str:
        prompt = req.user_prompt
        if (
            "threat context" in prompt.lower()
            or "candidate_decisions" in req.system_prompt
            or "P-THREAT-CONTEXT" in prompt
            or "Component/boundary architectural slice" in prompt
        ):
            if "component:svc-alpha" in prompt:
                return json.dumps(
                    {
                        "candidate_decisions": [],
                        "new_threats": [
                            {
                                "title": "Alpha missing integrity HMAC",
                                "scenario": "Tampered payload to svc-alpha.",
                                "weakness_class": "CWE-345",
                                "attack_vector": "network",
                                "target_ref": "component:svc-alpha",
                                "layer": "design_code",
                                "tags": [{"scheme": "CWE", "code": "CWE-345"}],
                                "fact_ids": [],
                                "evidence_ids": ["E1"],
                                "confidence": 0.75,
                            }
                        ],
                    }
                )
            return json.dumps(
                {
                    "candidate_decisions": [],
                    "new_threats": [
                        {
                            "title": "Beta injection risk",
                            "scenario": "Untrusted query parameter reaches beta.",
                            "weakness_class": "CWE-89",
                            "attack_vector": "network",
                            "target_ref": "component:svc-beta",
                            "layer": "design_code",
                            "tags": [{"scheme": "CWE", "code": "CWE-89"}],
                            "fact_ids": [],
                            "evidence_ids": ["E1"],
                            "confidence": 0.8,
                        }
                    ],
                }
            )
        if (
            "conditions" in prompt.lower() and "verdict" in req.system_prompt
        ) or "overall" in prompt.lower():
            return json.dumps(
                {
                    "conditions": [
                        {
                            "condition": "Evidence substantiates target",
                            "verdict": "yes",
                            "evidence_ids": ["E1"],
                            "quote_location": "E1:1-1",
                        }
                    ],
                    "overall": "verified",
                    "rationale": "Grounded directly in diagram element.",
                }
            )
        if "likelihood" in prompt.lower() and "impact" in prompt.lower():
            return json.dumps(
                {
                    "likelihood": {
                        "value": 4,
                        "factors": {
                            "exposure": "internet",
                            "skill_required": "low",
                            "authn_required": "yes",
                        },
                        "rationale": "Network exposed.",
                    },
                    "impact": {
                        "value": 4,
                        "factors": {"data_class": "pii", "scope": "single_tenant"},
                        "rationale": "PII exposed.",
                    },
                }
            )
        return json.dumps({"abuse_cases": []})

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        t_in = max(50, len(request.user_prompt) // 4)
        content = self._reply(request)
        t_out = max(30, len(content) // 4)
        self.total_tokens_in += t_in
        self.total_tokens_out += t_out
        return ProviderResponse(content=content, tokens_in=t_in, tokens_out=t_out, cost_usd=0.001)


def _settings(postgres_url: str, tmp_path: Path) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_path / "artifacts").as_uri(),
            "auth": AuthSettings(cookie_secure=False, session_ttl_seconds=3600, secret_key=None),
            "rate_limits": RateLimitSettings(
                login_max_attempts=50, login_window_seconds=60, upload_max_requests=50
            ),
            "ingest_limits": IngestLimits(
                allowed_local_roots=[str(tmp_path)], workspace_root=str(tmp_path / "ws")
            ),
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                providers=[{"name": "primary", "kind": "openai_compatible"}],
                job_classes={
                    name: LLMJobClassConfig(
                        provider="primary", model="eval-model", max_tokens=2000, temperature=0.0
                    )
                    for name in ("extraction", "reasoning", "vision", "reporting")
                },
            ),
        }
    )


def _seed_user(
    engine: Engine, tenant_id: uuid.UUID, email: str, role: Role = Role.ANALYST
) -> uuid.UUID:
    factory = create_session_factory(engine)
    with system_session(factory) as session:
        uid = uuid7()
        session.add(
            UserORM(
                id=uid,
                tenant_id=tenant_id,
                email=email,
                name="Step23 User",
                password_hash=hash_password("ValidPass!2026"),
                role=role,
                is_active=True,
            )
        )
        session.commit()
        return uid


def test_FR_M_4_M_7_R_4_incremental_rerun_and_diff_api_end_to_end(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """Unchanged nodes skip LLM on incremental re-run and diff API reports exact changes."""
    settings = _settings(migrated_engine.url.render_as_string(hide_password=False), tmp_path)
    app = create_app(settings=settings)
    factory = create_session_factory(migrated_engine)

    analyst_a = _seed_user(migrated_engine, tenant.tenant_a, "step23-a@example.com")
    _ = analyst_a
    analyst_b = _seed_user(migrated_engine, tenant.tenant_b, "step23-b@example.com")
    _ = analyst_b

    with TestClient(app) as client:
        login_res = client.post(
            "/api/v1/auth/login",
            json={"email": "step23-a@example.com", "password": "ValidPass!2026"},
        )
        assert login_res.status_code == 200
        csrf = client.cookies.get("tmp_csrf", "")
        hdrs = {"X-CSRF-Token": csrf}

        p_res = client.post(
            "/api/v1/projects",
            headers=hdrs,
            json={"name": "Incremental Project", "kind": "application", "approach": "artifact"},
        )
        assert p_res.status_code == 201
        project_id = uuid.UUID(p_res.json()["id"])

        # Seed model version v1 + Run 1
        with tenant_session(factory, tenant.tenant_a) as session:
            msvc = ModelService(session)
            v1 = msvc.create_version(project_id=project_id, label="v1")
            ev_alpha = EvidenceInput(
                kind="diagram", ref="arch.mmd#svc-alpha", range={"element_id": "svc-alpha"}
            )
            ev_beta = EvidenceInput(
                kind="diagram", ref="arch.mmd#svc-beta", range={"element_id": "svc-beta"}
            )

            n_alpha = msvc.upsert_node(
                version_id=v1.id,
                node_type="component",
                identity="svc-alpha",
                name="Service Alpha",
                attrs={"lang": "python"},
                layer=Layer.DESIGN_CODE,
                evidence=[ev_alpha],
            )
            n_beta = msvc.upsert_node(
                version_id=v1.id,
                node_type="component",
                identity="svc-beta",
                name="Service Beta",
                attrs={"lang": "java", "ver": "1"},
                layer=Layer.DESIGN_CODE,
                evidence=[ev_beta],
            )
            msvc.upsert_fact(
                version_id=v1.id,
                subject_kind="node",
                subject_id=n_alpha.id,
                key="authn.required",
                value=True,
                source_type=SourceType.DETERMINISTIC,
                confidence=0.9,
                status=FactStatus.PROPOSED,
                evidence=[ev_alpha],
                layer=Layer.IDENTITY_ACCESS,
                extractor="test:seed",
            )
            msvc.upsert_fact(
                version_id=v1.id,
                subject_kind="node",
                subject_id=n_beta.id,
                key="authn.required",
                value=False,
                source_type=SourceType.DETERMINISTIC,
                confidence=0.9,
                status=FactStatus.PROPOSED,
                evidence=[ev_beta],
                searched=["decorators"],
                layer=Layer.IDENTITY_ACCESS,
                extractor="test:seed",
            )
            run1 = RunORM(
                id=uuid7(),
                tenant_id=tenant.tenant_a,
                project_id=project_id,
                approach="artifact",
                config={"methodology": "stride", "taxonomies": ["cwe"]},
                result_version_id=v1.id,
            )
            session.add(run1)
            session.flush()
            v1.run_id = run1.id
            msvc.confirm_version(version_id=v1.id)
            run1_id = run1.id
            v1_id = v1.id
            session.commit()

        # Run 1 LLM stages (analyzes BOTH svc-alpha and svc-beta)
        p1 = _CountingLLMProvider()
        execute_threat_generation_stage(
            session_factory=factory,
            settings=settings,
            tenant_id=tenant.tenant_a,
            run_id=run1_id,
            input_hash="h1",
            provider=p1,
        )
        execute_verifying_stage(
            session_factory=factory,
            settings=settings,
            tenant_id=tenant.tenant_a,
            run_id=run1_id,
            input_hash="h1",
            provider=p1,
        )
        execute_scoring_stage(
            session_factory=factory,
            settings=settings,
            tenant_id=tenant.tenant_a,
            run_id=run1_id,
            input_hash="h1",
            provider=p1,
        )
        assert any("component:svc-alpha" in c.user_prompt for c in p1.calls)
        assert any("component:svc-beta" in c.user_prompt for c in p1.calls)

        # Mitigate Beta threat on v1 so re-triggering on changed svc-beta reopens it (FR-R-4)
        with tenant_session(factory, tenant.tenant_a) as session:
            t_beta = next(
                t
                for t in session.scalars(
                    select(ThreatORM).where(ThreatORM.version_id == v1_id)
                ).all()
                if "Beta" in t.title
            )
            t_beta.state = ThreatState.MITIGATED
            session.commit()

        # Seed Run 2 with explicit baseline_version_id=v1: svc-alpha UNCHANGED, svc-beta CHANGED
        with tenant_session(factory, tenant.tenant_a) as session:
            msvc = ModelService(session)
            v2 = msvc.create_version(project_id=project_id, parent_id=v1_id, label="v2")
            ev_alpha = EvidenceInput(
                kind="diagram", ref="arch.mmd#svc-alpha", range={"element_id": "svc-alpha"}
            )
            ev_beta_v2 = EvidenceInput(
                kind="diagram", ref="arch.mmd#svc-beta", range={"element_id": "svc-beta"}
            )

            # svc-alpha keeps identical stable_key, attrs, layer, and fact -> same content_hash!
            n_alpha2 = msvc.upsert_node(
                version_id=v2.id,
                node_type="component",
                identity="svc-alpha",
                name="Service Alpha",
                attrs={"lang": "python"},
                layer=Layer.DESIGN_CODE,
                evidence=[ev_alpha],
            )
            # svc-beta attrs changed -> new content_hash!
            n_beta2 = msvc.upsert_node(
                version_id=v2.id,
                node_type="component",
                identity="svc-beta",
                name="Service Beta",
                attrs={"lang": "java", "ver": "2"},
                layer=Layer.DESIGN_CODE,
                evidence=[ev_beta_v2],
            )
            msvc.upsert_fact(
                version_id=v2.id,
                subject_kind="node",
                subject_id=n_alpha2.id,
                key="authn.required",
                value=True,
                source_type=SourceType.DETERMINISTIC,
                confidence=0.9,
                status=FactStatus.PROPOSED,
                evidence=[ev_alpha],
                layer=Layer.IDENTITY_ACCESS,
                extractor="test:seed",
            )
            msvc.upsert_fact(
                version_id=v2.id,
                subject_kind="node",
                subject_id=n_beta2.id,
                key="authn.required",
                value=False,
                source_type=SourceType.DETERMINISTIC,
                confidence=0.9,
                status=FactStatus.PROPOSED,
                evidence=[ev_beta_v2],
                searched=["decorators"],
                layer=Layer.IDENTITY_ACCESS,
                extractor="test:seed",
            )
            run2 = RunORM(
                id=uuid7(),
                tenant_id=tenant.tenant_a,
                project_id=project_id,
                approach="artifact",
                config={"methodology": "stride", "taxonomies": ["cwe"]},
                baseline_version_id=v1_id,
                result_version_id=v2.id,
            )
            session.add(run2)
            session.flush()
            v2.run_id = run2.id
            msvc.confirm_version(version_id=v2.id)
            run2_id = run2.id
            v2_id = v2.id
            session.commit()

        # Run 2 LLM stages MUST NOT re-send unchanged svc-alpha to LLM!
        p2 = _CountingLLMProvider()
        tg2 = execute_threat_generation_stage(
            session_factory=factory,
            settings=settings,
            tenant_id=tenant.tenant_a,
            run_id=run2_id,
            input_hash="h2",
            provider=p2,
        )
        execute_verifying_stage(
            session_factory=factory,
            settings=settings,
            tenant_id=tenant.tenant_a,
            run_id=run2_id,
            input_hash="h2",
            provider=p2,
        )
        execute_scoring_stage(
            session_factory=factory,
            settings=settings,
            tenant_id=tenant.tenant_a,
            run_id=run2_id,
            input_hash="h2",
            provider=p2,
        )

        # Key Step 23 acceptance check: unchanged svc-alpha NOT sent to LLM + lower token cost!
        assert not any("component:svc-alpha" in c.user_prompt for c in p2.calls)
        assert any("component:svc-beta" in c.user_prompt for c in p2.calls)
        assert p2.total_tokens_in < p1.total_tokens_in
        assert tg2.counts["carried_forward"] >= 1

        # Verify carried-forward Alpha threat still exists & Beta threat reopened
        with tenant_session(factory, tenant.tenant_a) as session:
            v2_threats = list(
                session.scalars(select(ThreatORM).where(ThreatORM.version_id == v2_id)).all()
            )
            assert any("Alpha" in t.title for t in v2_threats)
            reopened = [t for t in v2_threats if "Beta" in t.title]
            assert len(reopened) == 1
            assert reopened[0].state in {ThreatState.PROPOSED, ThreatState.NEEDS_INFO}

        # Verify GET /api/v1/versions/{v1}/diff/{v2}
        diff_resp = client.get(f"/api/v1/versions/{v1_id}/diff/{v2_id}")
        assert diff_resp.status_code == 200
        body = diff_resp.json()
        assert body["summary"]["nodes_changed"] == 1
        assert body["summary"]["nodes_unchanged"] == 1
        assert body["changed_nodes"][0]["stable_key"] == "component:svc-beta"
        assert body["summary"]["threats_reopened"] == 1

        # Verify baseline auto-selection validates cross-project vs same project
        gsvc = GateService(session_factory=factory, settings=settings)
        auto_baseline = gsvc.resolve_baseline_version_id(
            tenant_id=tenant.tenant_a,
            project_id=project_id,
        )
        assert auto_baseline == v2_id

        # Tenant B cannot view Tenant A diff (RLS / 404)
        with TestClient(app) as client_b:
            login_b = client_b.post(
                "/api/v1/auth/login",
                json={"email": "step23-b@example.com", "password": "ValidPass!2026"},
            )
            assert login_b.status_code == 200
            forbidden_diff = client_b.get(f"/api/v1/versions/{v1_id}/diff/{v2_id}")
            assert forbidden_diff.status_code == 404


def test_FR_M_7_prepare_incremental_refresh_edges_facts_and_empty_baseline(
    migrated_engine: Engine,
    tenant: TenantPair,
) -> None:
    """Exercise empty baseline, unchanged/dirty edges, facts, controls, and idempotency."""
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        prepo = ProjectRepository(session)
        proj = prepo.create_project(name="IncEdge", kind="application")
        msvc = ModelService(session)
        trepo = ThreatRepository(session)

        # 1. Empty baseline early return
        v_empty_a = msvc.create_version(project_id=proj.id, label="empty-a")
        v_empty_b = msvc.create_version(project_id=proj.id, label="empty-b")
        empty_res = prepare_incremental_refresh(
            session=session,
            project_id=proj.id,
            baseline_version_id=v_empty_a.id,
            target_version_id=v_empty_b.id,
        )
        assert empty_res.carried_threat_keys == ()

        # 2. Populate baseline v1 with unchanged pair (a -> c), changed b, and edge/project facts
        ev = EvidenceInput(kind="diagram", ref="arch.mmd#1")
        v1 = msvc.create_version(project_id=proj.id, label="v1")
        n1_a = msvc.upsert_node(
            version_id=v1.id, node_type="component", identity="a", name="A", evidence=[ev]
        )
        n1_c = msvc.upsert_node(
            version_id=v1.id, node_type="component", identity="c", name="C", evidence=[ev]
        )
        n1_b = msvc.upsert_node(
            version_id=v1.id,
            node_type="component",
            identity="b",
            name="B",
            attrs={"v": 1},
            evidence=[ev],
        )
        e1_ac = msvc.upsert_edge(
            version_id=v1.id,
            edge_type=EdgeType.DATA_FLOW,
            src_node_id=n1_a.id,
            dst_node_id=n1_c.id,
            attrs={"tls": True},
            evidence=[ev],
        )
        e1_ab = msvc.upsert_edge(
            version_id=v1.id,
            edge_type=EdgeType.DATA_FLOW,
            src_node_id=n1_a.id,
            dst_node_id=n1_b.id,
            attrs={"tls": False},
            evidence=[ev],
        )
        f1_node = msvc.upsert_fact(
            version_id=v1.id,
            subject_kind="node",
            subject_id=n1_a.id,
            key="f.node",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[ev],
            extractor="test",
        )
        f1_edge = msvc.upsert_fact(
            version_id=v1.id,
            subject_kind="edge",
            subject_id=e1_ac.id,
            key="f.edge",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[ev],
            extractor="test",
        )
        f1_proj = msvc.upsert_fact(
            version_id=v1.id,
            subject_kind="project",
            subject_id=proj.id,
            key="f.proj",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[ev],
            extractor="test",
        )
        t_ac = trepo.create_threat(
            project_id=proj.id,
            version_id=v1.id,
            threat_key="tk-edge-ac",
            title="Edge AC threat",
            scenario="Unchanged edge threat",
            layer=Layer.DESIGN_CODE,
            state=ThreatState.PROPOSED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.8,
            evidence=[ev],
            target_links=[("edge", e1_ac.id)],
            fact_ids=[f1_node.fact.id, f1_edge.fact.id, f1_proj.fact.id],
            tags=[("CWE", "CWE-319")],
            controls=[("CTRL-TLS", "present", f1_edge.fact.id)],
        )
        t_ac.risk_level = Severity.LOW
        t_ac.risk_score = 3.0
        trepo.create_threat(
            project_id=proj.id,
            version_id=v1.id,
            threat_key="tk-edge-ab",
            title="Edge AB threat",
            scenario="Dirty edge threat",
            layer=Layer.DESIGN_CODE,
            state=ThreatState.PROPOSED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.8,
            evidence=[ev],
            target_links=[("edge", e1_ab.id)],
        )

        # Target v2 keeps a, c, e_ac identical; modifies b
        v2 = msvc.create_version(project_id=proj.id, label="v2", parent_id=v1.id)
        n2_a = msvc.upsert_node(
            version_id=v2.id, node_type="component", identity="a", name="A", evidence=[ev]
        )
        n2_c = msvc.upsert_node(
            version_id=v2.id, node_type="component", identity="c", name="C", evidence=[ev]
        )
        n2_b = msvc.upsert_node(
            version_id=v2.id,
            node_type="component",
            identity="b",
            name="B",
            attrs={"v": 2},
            evidence=[ev],
        )
        e2_ac = msvc.upsert_edge(
            version_id=v2.id,
            edge_type=EdgeType.DATA_FLOW,
            src_node_id=n2_a.id,
            dst_node_id=n2_c.id,
            attrs={"tls": True},
            evidence=[ev],
        )
        msvc.upsert_edge(
            version_id=v2.id,
            edge_type=EdgeType.DATA_FLOW,
            src_node_id=n2_a.id,
            dst_node_id=n2_b.id,
            attrs={"tls": False},
            evidence=[ev],
        )
        msvc.upsert_fact(
            version_id=v2.id,
            subject_kind="node",
            subject_id=n2_a.id,
            key="f.node",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[ev],
            extractor="test",
        )
        msvc.upsert_fact(
            version_id=v2.id,
            subject_kind="edge",
            subject_id=e2_ac.id,
            key="f.edge",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[ev],
            extractor="test",
        )
        msvc.upsert_fact(
            version_id=v2.id,
            subject_kind="project",
            subject_id=proj.id,
            key="f.proj",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[ev],
            extractor="test",
        )
        session.flush()

        res1 = prepare_incremental_refresh(
            session=session, project_id=proj.id, baseline_version_id=v1.id, target_version_id=v2.id
        )
        assert res1.carried_threat_keys == ("tk-edge-ac",)
        # Second invocation hits existing_target_keys idempotency path cleanly
        res2 = prepare_incremental_refresh(
            session=session, project_id=proj.id, baseline_version_id=v1.id, target_version_id=v2.id
        )
        assert res2.carried_threat_keys == ("tk-edge-ac",)
        session.commit()
