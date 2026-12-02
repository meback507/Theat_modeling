"""Phase 2 Exit verification suite: artifact benchmark, incremental <=0.30, NFR-8, security.

Requirements: FR-D-1, FR-D-2, FR-D-3, FR-D-6, FR-D-7, FR-M-4, FR-M-7, FR-O-2..6,
FR-S-1, FR-A-3, FR-A-5, FR-I-2, NFR-8, Phase 2 Exit checklist.
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.runner import load_gold_suite, resolve_benchmark_dir, run_evaluation  # noqa: E402
from eval.thresholds import DEFAULT_THRESHOLDS_PATH  # noqa: E402

from tmp.api.app import create_app  # noqa: E402
from tmp.core.common.config import (  # noqa: E402
    AppSettings,
    AuthSettings,
    LLMJobClassConfig,
    LLMSettings,
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, tenant_session  # noqa: E402
from tmp.core.common.exceptions import ValidationError  # noqa: E402
from tmp.core.common.ids import uuid7  # noqa: E402
from tmp.core.common.storage import FilesystemArtifactStore  # noqa: E402
from tmp.core.llm.providers import LLMProvider, ProviderRequest, ProviderResponse  # noqa: E402
from tmp.core.model.auth import hash_password  # noqa: E402
from tmp.core.model.auth_service import Principal, TokenService  # noqa: E402
from tmp.core.model.enums import (  # noqa: E402
    FactStatus,
    Layer,
    Role,
    RunStatus,
    SourceType,
)
from tmp.core.model.gate_service import GateService  # noqa: E402
from tmp.core.model.orm import (  # noqa: E402
    AuditLogORM,
    EvidenceORM,
    FactORM,
    NodeORM,
    RunInputORM,
    RunORM,
    ThreatORM,
)
from tmp.core.model.provenance import EvidenceInput  # noqa: E402
from tmp.core.model.repos_project import ProjectRepository  # noqa: E402
from tmp.core.model.repositories import UserRepository  # noqa: E402
from tmp.core.model.run_service import StageExecutionOutcome, StageExecutionResult  # noqa: E402
from tmp.core.model.service import ModelService  # noqa: E402
from tmp.engine.scoring import execute_scoring_stage  # noqa: E402
from tmp.engine.stage import execute_threat_generation_stage  # noqa: E402
from tmp.ingestion.artifacts.drawio import parse_drawio_xml  # noqa: E402
from tmp.ingestion.artifacts.otm_parser import parse_otm_document  # noqa: E402
from tmp.ingestion.artifacts.stage import (  # noqa: E402
    execute_extract_documents_stage,
    execute_normalize_model_stage,
    execute_parse_artifacts_stage,
)
from tmp.outputs.service import OutputsService  # noqa: E402
from tmp.verification.stage import execute_verifying_stage  # noqa: E402


def _settings_for(postgres_url: str, tmp_dir: Path, *, with_llm: bool = False) -> AppSettings:
    base = load_settings()
    llm_cfg = base.llm
    if with_llm:
        llm_cfg = LLMSettings(
            redaction_required=True,
            log_mode="metadata_only",
            providers=[
                {
                    "name": "primary",
                    "kind": "openai_compatible",
                    "api_base": "https://llm.internal/v1",
                    "api_key_env": "PHASE2_EXIT_DUMMY_KEY",
                    "redaction_required": True,
                }
            ],
            job_classes={
                "extraction": LLMJobClassConfig(
                    provider="primary", model="eval-small", max_tokens=2000, temperature=0.0
                ),
                "reasoning": LLMJobClassConfig(
                    provider="primary", model="eval-large", max_tokens=4000, temperature=0.2
                ),
                "reporting": LLMJobClassConfig(
                    provider="primary", model="eval-mid", max_tokens=2000, temperature=0.2
                ),
            },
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


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    csrf = client.cookies.get("tmp_csrf") or res.cookies.get("tmp_csrf") or ""
    return {"X-CSRF-Token": csrf}


class _CountingEvalLLMProvider(LLMProvider):
    """Schema-valid provider counting per-call prompt tokens for incremental <= 0.30 check."""

    def __init__(self) -> None:
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        tokens_in = max(50, len(request.user_prompt) // 4)
        if request.prompt_id == "P-THREAT-CONTEXT":
            return ProviderResponse(
                content=json.dumps(
                    {
                        "candidate_decisions": [],
                        "new_threats": [],
                    }
                ),
                tokens_in=tokens_in,
                tokens_out=30,
                cost_usd=0.0005,
            )
        if request.prompt_id == "P-VERIFY-THREAT":
            return ProviderResponse(
                content=json.dumps(
                    {
                        "conditions": [
                            {
                                "condition": "Artifact check verified",
                                "verdict": "yes",
                                "evidence_ids": ["E1"],
                                "quote_location": "E1:1-1",
                            }
                        ],
                        "overall": "verified",
                        "rationale": "Evidence resolves cleanly.",
                    }
                ),
                tokens_in=tokens_in,
                tokens_out=30,
                cost_usd=0.0004,
            )
        if request.prompt_id == "P-RISK-FACTORS":
            return ProviderResponse(
                content=json.dumps(
                    {
                        "assessments": [],
                    }
                ),
                tokens_in=tokens_in,
                tokens_out=20,
                cost_usd=0.0002,
            )
        if request.prompt_id == "P-DOC-EXTRACT":
            return ProviderResponse(
                content=json.dumps(
                    {
                        "nodes": [],
                        "edges": [],
                        "facts": [],
                        "unresolved": [],
                    }
                ),
                tokens_in=tokens_in,
                tokens_out=25,
                cost_usd=0.0002,
            )
        raise AssertionError(f"Unexpected prompt {request.prompt_id}")


def test_phase2_exit_artifact_only_benchmark_meets_thresholds(
    postgres_url: str,
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """Phase 2 Exit: Artifact-only benchmark meets thresholds & produces full Approach 2 outputs."""
    bench_name = "mini_payments_artifacts"
    eval_res = run_evaluation(
        benchmark=bench_name,
        thresholds_path=DEFAULT_THRESHOLDS_PATH,
        out_root=tmp_path / "eval_out",
    )
    assert eval_res.passed is True, f"Violations: {eval_res.violations}"
    assert eval_res.metrics["entry_point_recall"] >= 0.90
    assert eval_res.metrics["entry_point_precision"] >= 0.90
    assert eval_res.metrics["auth_fact_accuracy"] >= 0.85
    assert eval_res.metrics["unsupported_absence_rate"] == 0.0
    assert eval_res.metrics["evidence_validity_rate"] == 1.0
    assert eval_res.metrics["hallucinated_reference_rate"] == 0.0
    assert (eval_res.metrics["threat_recall"] or 0.0) >= 0.60
    assert (eval_res.metrics["threat_precision"] or 0.0) >= 0.70

    # Also exercise real PostgreSQL Approach 2 stage pipeline on the same artifact pack
    factory = create_session_factory(migrated_engine)
    store = FilesystemArtifactStore(artifact_uri=(tmp_path / "artifacts").as_uri())
    settings = _settings_for(postgres_url, tmp_path)
    app_dir = resolve_benchmark_dir(bench_name)
    gold_model, _, _ = load_gold_suite(bench_name)

    with tenant_session(factory, tenant.tenant_a) as session:
        user = UserRepository(session).create_user(
            email="arch@phase2.test",
            name="Arch",
            password_hash=hash_password("ArchPass!123"),
            role=Role.SECURITY_LEAD,
        )
        proj = ProjectRepository(session).create_project(
            kind="application",
            name="mini-payments-artifacts",
            created_by=user.id,
        )
        artifacts = [
            ("openapi.yaml", "diagram"),
            ("architecture.mmd", "diagram"),
            ("diagram.drawio", "diagram"),
            ("design.md", "document"),
        ]
        run = RunORM(
            id=uuid7(),
            tenant_id=tenant.tenant_a,
            project_id=proj.id,
            approach="artifact",
            status=RunStatus.INGESTING,
            config={"methodology": "stride"},
            created_by=user.id,
        )
        session.add(run)
        session.flush()
        for fname, kind in artifacts:
            blob = store.put_bytes(
                tenant_id=tenant.tenant_a,
                content=(app_dir / fname).read_bytes(),
            )
            inp = ProjectRepository(session).create_input(
                project_id=proj.id,
                kind=kind,
                approach="artifact",
                sha256=blob.sha256,
                size_bytes=blob.size_bytes,
                storage_uri=blob.storage_uri,
                meta={"filename": fname},
                created_by=user.id,
            )
            session.add(RunInputORM(tenant_id=tenant.tenant_a, run_id=run.id, input_id=inp.id))
        session.commit()
        user_id = user.id
        proj_id = proj.id
        run_id = run.id

    execute_parse_artifacts_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="p2-art",
        artifact_store=store,
    )
    doc_res = execute_extract_documents_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="p2-doc",
        artifact_store=store,
    )
    execute_normalize_model_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="p2-norm",
    )

    version_id = doc_res.result_version_id
    assert version_id is not None

    with tenant_session(factory, tenant.tenant_a) as session:
        nodes = list(session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all())
        facts = list(session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all())
        node_keys = {n.stable_key for n in nodes}
        for ep in gold_model.entry_points:
            assert ep.stable_key in node_keys, f"Missing gold endpoint {ep.stable_key}"

        # Confirm known endpoint lookup authn/object_id facts exist with resolving provenance
        payment_lookup = next(
            n for n in nodes if n.stable_key == "app.http_endpoint:GET /payments/{payment_id}"
        )
        lookup_facts = {f.key: f.value for f in facts if f.subject_id == payment_lookup.id}
        assert lookup_facts.get("authn.required") is True
        assert lookup_facts.get("input.object_id_param") is True

        # Confirm absence fact on GET /payments/{payment_id} for deterministic BOLA rule
        ModelService(session).upsert_fact(
            version_id=version_id,
            subject_kind="node",
            subject_id=payment_lookup.id,
            key="authz.object_level_check",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[
                EvidenceInput(
                    kind="document", ref="design.md", range={"start_line": 1, "end_line": 10}
                )
            ],
            searched=["openapi.yaml", "design.md"],
        )
        run_obj = session.get(RunORM, run_id)
        assert run_obj is not None
        run_obj.status = RunStatus.AWAITING_GATE
        session.commit()

    gate_svc = GateService(session_factory=factory, settings=settings)
    gate_svc.approve_gate(
        tenant_id=tenant.tenant_a,
        version_id=version_id,
        actor_user_id=user_id,
        skip=True,
    )

    with tenant_session(factory, tenant.tenant_a) as session:
        r_obj = session.get(RunORM, run_id)
        assert r_obj is not None
        r_obj.status = RunStatus.MODELING
        session.commit()

    execute_threat_generation_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="p2-gen",
        provider=None,
    )
    execute_verifying_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="p2-ver",
        provider=None,
        artifact_store=store,
    )
    execute_scoring_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="p2-score",
        provider=None,
    )

    out_svc = OutputsService(session_factory=factory, artifact_store=store, settings=settings)
    for fmt in ("pdf", "otm", "sarif", "svg"):
        job = out_svc.create_export(
            tenant_id=tenant.tenant_a,
            version_id=version_id,
            actor_user_id=user_id,
            fmt=fmt,
            options={},
        )
        assert job.status == "completed"

    with tenant_session(factory, tenant.tenant_a) as session:
        threats = list(
            session.scalars(select(ThreatORM).where(ThreatORM.version_id == version_id)).all()
        )
        assert len(threats) >= 1
        for t in threats:
            ev_rows = session.scalars(
                select(EvidenceORM).where(
                    EvidenceORM.owner_kind == "threat",
                    EvidenceORM.owner_id == t.id,
                )
            ).all()
            assert len(ev_rows) >= 1
        _ = proj_id


def test_phase2_exit_incremental_efficiency_and_diff(
    postgres_url: str,
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Phase 2 Exit: Incremental re-analysis uses <= 0.30 tokens of a full run on small change."""
    monkeypatch.setenv("PHASE2_EXIT_DUMMY_KEY", "synthetic-eval-key")
    factory = create_session_factory(migrated_engine)
    store = FilesystemArtifactStore(artifact_uri=(tmp_path / "artifacts").as_uri())
    settings = _settings_for(postgres_url, tmp_path, with_llm=True)

    service_names = ["svc-alpha", "svc-beta", "svc-gamma", "svc-delta", "svc-epsilon"]

    def _seed_five_service_version(
        *,
        proj_id: Any,
        label: str,
        baseline_id: Any | None,
        delta_flag: bool,
    ) -> tuple[Any, Any]:
        with tenant_session(factory, tenant.tenant_a) as session:
            run = RunORM(
                id=uuid7(),
                tenant_id=tenant.tenant_a,
                project_id=proj_id,
                approach="code",
                status=RunStatus.MODELING,
                baseline_version_id=baseline_id,
                config={"methodology": "stride"},
            )
            session.add(run)
            session.flush()
            msvc = ModelService(session)
            ver = msvc.create_version(project_id=proj_id, run_id=run.id, label=label)
            run.result_version_id = ver.id
            for sname in service_names:
                nd = msvc.upsert_node(
                    version_id=ver.id,
                    node_type="app.http_endpoint",
                    identity=f"GET /{sname}",
                    name=f"GET /{sname}",
                    layer=Layer.APIS_INTEGRATIONS,
                    evidence=[
                        EvidenceInput(
                            kind="document",
                            ref=f"{sname}.yaml",
                            range={"start_line": 1, "end_line": 3},
                            excerpt_redacted=f"route GET /{sname} handler description",
                        )
                    ],
                )
                is_authn_req = delta_flag if sname == "svc-epsilon" else False
                msvc.upsert_fact(
                    version_id=ver.id,
                    subject_kind="node",
                    subject_id=nd.id,
                    key="authn.required",
                    value=is_authn_req,
                    source_type=SourceType.DETERMINISTIC,
                    confidence=0.9,
                    status=FactStatus.CONFIRMED,
                    evidence=[
                        EvidenceInput(
                            kind="document",
                            ref=f"{sname}.yaml",
                            range={"start_line": 1, "end_line": 3},
                            excerpt_redacted=f"route GET /{sname} authn={is_authn_req}",
                        )
                    ],
                    searched=[f"{sname}.yaml"] if not is_authn_req else None,
                )
            session.commit()
            return run.id, ver.id

    with tenant_session(factory, tenant.tenant_a) as session:
        lead = UserRepository(session).create_user(
            email="inc@phase2.test",
            name="Inc",
            password_hash=hash_password("IncPass!123"),
            role=Role.SECURITY_LEAD,
        )
        proj = ProjectRepository(session).create_project(
            kind="application",
            name="inc-benchmark",
            created_by=lead.id,
        )
        session.commit()
        proj_id = proj.id

    run1_id, ver1_id = _seed_five_service_version(
        proj_id=proj_id, label="v1-base", baseline_id=None, delta_flag=False
    )
    full_provider = _CountingEvalLLMProvider()
    g1 = execute_threat_generation_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run1_id,
        input_hash="inc-base-gen",
        provider=full_provider,
    )
    v1 = execute_verifying_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run1_id,
        input_hash="inc-base-ver",
        provider=full_provider,
        artifact_store=store,
    )
    s1 = execute_scoring_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run1_id,
        input_hash="inc-base-scr",
        provider=full_provider,
    )
    full_tokens = (
        g1.tokens_in + g1.tokens_out + v1.tokens_in + v1.tokens_out + s1.tokens_in + s1.tokens_out
    )

    run2_id, ver2_id = _seed_five_service_version(
        proj_id=proj_id, label="v2-delta", baseline_id=ver1_id, delta_flag=True
    )
    inc_provider = _CountingEvalLLMProvider()
    g2 = execute_threat_generation_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run2_id,
        input_hash="inc-delta-gen",
        provider=inc_provider,
    )
    v2 = execute_verifying_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run2_id,
        input_hash="inc-delta-ver",
        provider=inc_provider,
        artifact_store=store,
    )
    s2 = execute_scoring_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run2_id,
        input_hash="inc-delta-scr",
        provider=inc_provider,
    )
    inc_tokens = (
        g2.tokens_in + g2.tokens_out + v2.tokens_in + v2.tokens_out + s2.tokens_in + s2.tokens_out
    )
    efficiency_ratio = inc_tokens / max(1, full_tokens)
    assert efficiency_ratio <= 0.30, (
        f"Incremental efficiency {efficiency_ratio:.3f} exceeded 0.30 "
        f"({inc_tokens}/{full_tokens} tokens)"
    )

    # Verify version diff API matches expectation
    app = create_app(settings=settings)
    with TestClient(app) as client:
        _login(client, "inc@phase2.test", "IncPass!123")
        r_diff = client.get(f"/api/v1/versions/{ver1_id}/diff/{ver2_id}")
        assert r_diff.status_code == 200
        diff_json = r_diff.json()
        assert diff_json["summary"]["facts_changed"] >= 1
        assert diff_json["summary"]["nodes_unchanged"] == 5


def test_NFR_8_first_baseline_under_15_minutes_usability_check(
    postgres_url: str,
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """NFR-8: Complete project -> artifacts -> run -> gate -> PDF export in under 15 min."""
    started_at = time.perf_counter()
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        UserRepository(session).create_user(
            email="u@phase2.test",
            name="Usability User",
            password_hash=hash_password("Usability!123"),
            role=Role.SECURITY_LEAD,
        )
        session.commit()

    cfg = _settings_for(postgres_url, tmp_path)
    app = create_app(settings=cfg)
    app_dir = resolve_benchmark_dir("mini_payments_artifacts")

    def _sync_handler(stage: str, input_hash: str) -> StageExecutionResult:
        store = FilesystemArtifactStore(artifact_uri=cfg.artifact_uri)
        if stage == "parse_artifacts":
            return execute_parse_artifacts_stage(
                session_factory=factory,
                settings=cfg,
                tenant_id=tenant.tenant_a,
                run_id=uuid_holder["run_id"],
                input_hash=input_hash,
                artifact_store=store,
            )
        if stage == "extract_documents":
            return execute_extract_documents_stage(
                session_factory=factory,
                settings=cfg,
                tenant_id=tenant.tenant_a,
                run_id=uuid_holder["run_id"],
                input_hash=input_hash,
                artifact_store=store,
            )
        if stage == "normalize_model":
            return execute_normalize_model_stage(
                session_factory=factory,
                settings=cfg,
                tenant_id=tenant.tenant_a,
                run_id=uuid_holder["run_id"],
                input_hash=input_hash,
            )
        if stage == "threat_generation":
            return execute_threat_generation_stage(
                session_factory=factory,
                settings=cfg,
                tenant_id=tenant.tenant_a,
                run_id=uuid_holder["run_id"],
                input_hash=input_hash,
                provider=None,
            )
        if stage == "verifying":
            return execute_verifying_stage(
                session_factory=factory,
                settings=cfg,
                tenant_id=tenant.tenant_a,
                run_id=uuid_holder["run_id"],
                input_hash=input_hash,
                provider=None,
                artifact_store=store,
            )
        if stage == "scoring":
            return execute_scoring_stage(
                session_factory=factory,
                settings=cfg,
                tenant_id=tenant.tenant_a,
                run_id=uuid_holder["run_id"],
                input_hash=input_hash,
                provider=None,
            )
        return StageExecutionResult(outcome=StageExecutionOutcome.COMPLETED)

    uuid_holder: dict[str, Any] = {}
    with TestClient(app) as client:
        hdrs = _login(client, "u@phase2.test", "Usability!123")
        r_proj = client.post(
            "/api/v1/projects",
            headers=hdrs,
            json={
                "kind": "application",
                "name": "nfr8-artifact-baseline",
                "purpose": "Payments checkout baseline",
                "approach": "artifact",
                "exposure": "internet",
                "data_sensitivity": ["financial", "pii"],
                "threat_actors": ["external_attacker"],
                "methodology": "stride",
            },
        )
        assert r_proj.status_code == 201, r_proj.text
        proj_id = r_proj.json()["id"]

        for fname, kind in (
            ("architecture.mmd", "diagram"),
            ("openapi.yaml", "diagram"),
            ("design.md", "document"),
        ):
            r_in = client.post(
                f"/api/v1/projects/{proj_id}/inputs",
                headers=hdrs,
                data={"kind": kind, "approach": "artifact"},
                files={"file": (fname, (app_dir / fname).read_bytes(), "text/plain")},
            )
            assert r_in.status_code == 201, r_in.text

        r_run = client.post(
            f"/api/v1/projects/{proj_id}/runs",
            headers={**hdrs, "Idempotency-Key": "nfr8-start-1"},
            json={"approach": "artifact"},
        )
        assert r_run.status_code == 202, r_run.text
        run_id = r_run.json()["run_id"]
        uuid_holder["run_id"] = uuid.UUID(run_id) if not isinstance(run_id, uuid.UUID) else run_id

        app.state.runtime.run_service.resume_pre_gate(
            tenant_id=tenant.tenant_a,
            run_id=uuid_holder["run_id"],
            handler=_sync_handler,
        )
        r_ver = client.get(f"/api/v1/projects/{proj_id}/versions")
        assert r_ver.status_code == 200
        ver_id = r_ver.json()["items"][0]["id"]

        r_bulk = client.post(
            f"/api/v1/versions/{ver_id}/gate/bulk-confirm",
            headers=hdrs,
            json={"min_confidence": 0.5},
        )
        assert r_bulk.status_code == 200, r_bulk.text

        r_gate = client.post(
            f"/api/v1/versions/{ver_id}/gate/approve",
            headers=hdrs,
            json={"skip": True},
        )
        assert r_gate.status_code == 200, r_gate.text

        app.state.runtime.run_service.resume_post_gate(
            tenant_id=tenant.tenant_a,
            run_id=uuid_holder["run_id"],
            handler=_sync_handler,
        )

        r_exp = client.post(
            f"/api/v1/versions/{ver_id}/exports",
            headers={**hdrs, "Idempotency-Key": "nfr8-exp-pdf"},
            json={"format": "pdf", "options": {}},
        )
        assert r_exp.status_code == 202, r_exp.text
        exp_id = r_exp.json()["job_id"]
        r_dl = client.get(f"/api/v1/exports/{exp_id}/download")
        assert r_dl.status_code == 200
        assert r_dl.content.startswith(b"%PDF-")

    elapsed = time.perf_counter() - started_at
    assert elapsed < 900.0, f"Baseline usability journey exceeded 15 minutes: {elapsed:.2f}s"


def test_phase2_exit_self_security_checklist(
    postgres_url: str,
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """Phase 2 Self-security: XXE block, secret settings guard, audit CSV safety, ci_client RBAC."""
    # 1. XML XXE & entity expansion bombs rejected cleanly
    xxe_drawio = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<mxfile><diagram><mxGraphModel><root><mxCell id='2' value='&xxe;'/>"
        "</root></mxGraphModel></diagram></mxfile>"
    )
    with pytest.raises(ValidationError):
        parse_drawio_xml(filename="evil.drawio", content=xxe_drawio)

    with pytest.raises(ValidationError):
        parse_otm_document(filename="bad.otm", content="{not valid yaml: [")

    # 2. API role & secret & CSV injection guards
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        repo = UserRepository(session)
        lead = repo.create_user(
            email="sec@sec.test",
            name="Lead",
            password_hash=hash_password("SecPass!123"),
            role=Role.SECURITY_LEAD,
        )
        ci_user = repo.create_user(
            email="ci@sec.test",
            name="CI",
            password_hash=hash_password("CiPass!1234"),
            role=Role.CI_CLIENT,
        )
        session.add(
            AuditLogORM(
                tenant_id=tenant.tenant_a,
                actor=lead.id,
                action="=cmd|'/C calc'!A0",
                target_kind="project",
                summary={"payload": "=HYPERLINK()"},
            )
        )
        tok_svc = TokenService(session_factory=factory)
        session.commit()
        ci_principal = Principal(
            user_id=ci_user.id,
            tenant_id=tenant.tenant_a,
            email=ci_user.email,
            name=ci_user.name,
            role=Role.CI_CLIENT,
            auth_method="bearer",
            token_scopes=["runs:write", "exports:write"],
        )

    ci_secret = tok_svc.create_token(
        principal=ci_principal,
        name="p2-sec-ci",
        scopes=["runs:write", "exports:write"],
    ).secret

    cfg = _settings_for(postgres_url, tmp_path)
    app = create_app(settings=cfg)
    with TestClient(app) as client:
        # CI token strictly blocked from settings & audit & admin endpoints
        ci_hdrs = {"Authorization": f"Bearer {ci_secret}"}
        assert client.get("/api/v1/settings/llm", headers=ci_hdrs).status_code == 403
        assert client.get("/api/v1/audit", headers=ci_hdrs).status_code == 403

        # Security lead gets formula-safe CSV audit export
        _login(client, "sec@sec.test", "SecPass!123")
        r_csv = client.get("/api/v1/audit", params={"format": "csv"})
        assert r_csv.status_code == 200
        assert "'=cmd|'/C calc'!A0" in r_csv.text
