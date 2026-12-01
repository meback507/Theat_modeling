"""Step 24 integration tests: Rich exports API, P-REQ-TESTS, P-REPORT-SUMMARY & RLS.

Requirements: FR-O-2, FR-O-3, FR-O-4, FR-O-5, FR-O-6, FR-O-9, FR-T-8, FR-A-6.
"""

from __future__ import annotations

import io
import json
import os
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    LLMJobClassConfig,
    LLMSettings,
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, system_session, tenant_session
from tmp.core.common.ids import uuid7
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.kb.orm import KBItemORM, KBSourceORM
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
from tmp.core.model.orm import AssumptionORM, RequirementORM, RunORM, TestCaseORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_project import ProjectRepository
from tmp.core.model.repos_threat import ThreatRepository
from tmp.core.model.repositories import UserRepository
from tmp.core.model.service import ModelService
from tmp.ingestion.artifacts.otm_parser import parse_otm_document
from tmp.outputs.service import OutputsService


class _Step24FakeLLMProvider:
    """Deterministic fake provider supporting P-REQ-TESTS and P-REPORT-SUMMARY."""

    def __init__(self) -> None:
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        if "standard_ref" in request.system_prompt or "zap_context" in request.system_prompt:
            return ProviderResponse(
                content=json.dumps(
                    {
                        "requirements": [
                            {
                                "title": "Require parameterized SQL statements",
                                "body": "Never interpolate user input into query text.",
                                "standard_ref": "ASVS 5.3.4",
                            }
                        ],
                        "tests": [
                            {
                                "kind": "authorization",
                                "title": "Deny cross-account invoice lookup",
                                "steps": ["Login as user B", "GET /invoices/acct-a"],
                                "expected": "Returns 403/404",
                                "spec": {"method": "GET", "path": "/invoices/{id}"},
                            },
                            {
                                "kind": "injection",
                                "title": "SQL injection payload verification",
                                "steps": ["Send quote payload in query parameter"],
                                "expected": "Query fails safely without SQL syntax error",
                                "spec": {"payload": "' OR 1=1--"},
                            },
                            {
                                "kind": "zap_context",
                                "title": "ZAP API scan context",
                                "steps": ["Import context YAML into ZAP"],
                                "expected": "Targets billing endpoints",
                                "spec": {"urls": ["/invoices"]},
                            },
                            {
                                "kind": "semgrep_rule",
                                "title": "Semgrep SQLi guard",
                                "steps": ["Execute semgrep over service package"],
                                "expected": "Zero SQLi hits",
                                "spec": {"id": "tmp-sqli-check", "languages": ["python"]},
                            },
                        ],
                    }
                ),
                tokens_in=150,
                tokens_out=110,
            )
        return ProviderResponse(
            content=json.dumps(
                {
                    "summary": (
                        "UNCONFIRMED MODEL summary: 1 high-severity SQL injection threat found; "
                        "not assessed layers include infra_cloud and human_org."
                    ),
                    "key_risks": ["tk-api-sqli on POST /invoices (HIGH)"],
                    "limitations": [
                        "UNCONFIRMED MODEL: confirmation gate not yet approved.",
                        "Not assessed layers: infra_cloud, human_org.",
                    ],
                }
            ),
            tokens_in=100,
            tokens_out=80,
        )


def _settings_for(postgres_url: str, tmp_dir: Path) -> AppSettings:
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
                providers=[{"name": "primary", "kind": "openai_compatible"}],
                job_classes={
                    name: LLMJobClassConfig(
                        provider="primary", model="eval-model", max_tokens=2000, temperature=0.0
                    )
                    for name in ("extraction", "reasoning", "vision", "reporting")
                },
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


def test_FR_O_2_to_O_6_T_8_all_export_formats_req_tests_and_rls(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """All Step 24 export formats, OTM round-trip, P-REQ-TESTS, and RLS work end-to-end."""
    postgres_url = migrated_engine.url.render_as_string(hide_password=False)
    settings = _settings_for(postgres_url, tmp_path)
    factory = create_session_factory(migrated_engine)

    with system_session(factory) as sys_session:
        kb_src = KBSourceORM(id="ASVS", name="OWASP ASVS", version="4.0.3", license="CC-BY-SA-4.0")
        sys_session.add(kb_src)
        sys_session.flush()
        sys_session.add(
            KBItemORM(
                source_id="ASVS",
                code="ASVS 5.3.4",
                title="Parameterized SQL Queries",
                body={"summary": "Use bind parameters.", "standard_ref": "ASVS 5.3.4"},
            )
        )
        sys_session.commit()

    with tenant_session(factory, tenant.tenant_a) as session:
        user_a = UserRepository(session).create_user(
            email="step24-a@example.com",
            name="Step24 Analyst",
            password_hash=hash_password("ValidPass!2026"),
            role=Role.ANALYST,
        )
        proj = ProjectRepository(session).create_project(
            kind="application",
            name="Step24 Billing",
            created_by=user_a.id,
        )
        run = RunORM(
            id=uuid7(),
            tenant_id=tenant.tenant_a,
            project_id=proj.id,
            approach="artifact",
            config={"unconfirmed_model": True},
        )
        session.add(run)
        session.flush()

        msvc = ModelService(session)
        ver = msvc.create_version(project_id=proj.id, run_id=run.id, label="v1-unconfirmed")
        ver.is_confirmed = False
        ver.completeness = {
            "assessed_layers": 2,
            "layers": {
                Layer.DESIGN_CODE.value: {"score": 0.9, "evidence_count": 3},
                Layer.APIS_INTEGRATIONS.value: {"score": 0.8, "evidence_count": 2},
            },
        }
        run.result_version_id = ver.id

        ev_diag = EvidenceInput(kind="diagram", ref="arch.mmd#app-zone")
        ev_file = EvidenceInput(
            kind="file", ref="app/billing.py", range={"start_line": 12, "end_line": 18}
        )
        tz = msvc.upsert_node(
            version_id=ver.id,
            node_type="trust_boundary",
            identity="app-zone",
            name="App Zone",
            layer=Layer.DEPLOYMENT_ENV,
            evidence=[ev_diag],
        )
        ep = msvc.upsert_node(
            version_id=ver.id,
            node_type="app.http_endpoint",
            identity="POST /invoices",
            name="POST /invoices",
            parent_node_id=tz.id,
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[ev_file],
        )
        db = msvc.upsert_node(
            version_id=ver.id,
            node_type="datastore",
            identity="billing_db",
            name="Billing DB",
            parent_node_id=tz.id,
            layer=Layer.DATA,
            evidence=[ev_diag],
        )
        msvc.upsert_edge(
            version_id=ver.id,
            edge_type=EdgeType.DATA_FLOW,
            src_node_id=ep.id,
            dst_node_id=db.id,
            attrs={"protocol": "SQL", "encrypted": False},
            evidence=[ev_file],
        )
        f_sqli = msvc.upsert_fact(
            version_id=ver.id,
            subject_kind="node",
            subject_id=ep.id,
            key="input.raw_sql",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[ev_file],
            layer=Layer.DESIGN_CODE,
            extractor="test",
        ).fact
        session.add(
            AssumptionORM(
                id=uuid7(),
                tenant_id=tenant.tenant_a,
                version_id=ver.id,
                fact_id=f_sqli.id,
                reason="Database connection encryption defaults to false in dev zone.",
            )
        )

        th = ThreatRepository(session).create_threat(
            project_id=proj.id,
            version_id=ver.id,
            threat_key="tk-api-sqli",
            title="SQL injection in billing query",
            scenario="Unvalidated parameter reaches cursor.execute.",
            weakness_class="CWE-89",
            layer=Layer.DESIGN_CODE,
            state=ThreatState.VERIFIED,
            verification=VerificationState.VERIFIED,
            confidence=0.9,
            evidence=[ev_file],
            target_links=[("node", ep.id)],
            fact_ids=[f_sqli.id],
            controls=[("MIT-SQL-PARAM", "absent", f_sqli.id)],
            tags=[("CWE", "CWE-89")],
            unconfirmed_model=True,
        )
        th.risk_score = 16.0
        th.risk_level = Severity.HIGH
        th.residual_risk = Severity.HIGH
        session.commit()
        ver_id = ver.id
        th_id = th.id

    with tenant_session(factory, tenant.tenant_b) as session:
        UserRepository(session).create_user(
            email="step24-b@example.com",
            name="Tenant B Analyst",
            password_hash=hash_password("ValidPass!2026"),
            role=Role.ANALYST,
        )
        session.commit()

    # Generate requirements & test cases via P-REQ-TESTS gateway
    fake_llm = _Step24FakeLLMProvider()
    out_svc = OutputsService(
        session_factory=factory,
        artifact_store=FilesystemArtifactStore(artifact_uri=settings.artifact_uri),
        settings=settings,
    )
    gen_res = out_svc.generate_req_tests(
        tenant_id=tenant.tenant_a,
        version_id=ver_id,
        provider=fake_llm,
    )
    assert gen_res.requirements_created >= 1
    assert gen_res.test_cases_created >= 4

    with tenant_session(factory, tenant.tenant_a) as session:
        reqs = list(session.scalars(select(RequirementORM)).all())
        tcs = list(session.scalars(select(TestCaseORM).where(TestCaseORM.threat_id == th_id)).all())
        assert any(r.standard_ref == "ASVS 5.3.4" for r in reqs)
        assert {tc.kind for tc in tcs} >= {
            "authorization",
            "injection",
            "zap_context",
            "semgrep_rule",
        }

    # Verify HTTP endpoints: GET /threats/{id}/tests + Step 24 export formats + RLS
    app = create_app(settings)
    with TestClient(app) as client:
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"email": "step24-a@example.com", "password": "ValidPass!2026"},
            ).status_code
            == 200
        )
        hdrs = {"X-CSRF-Token": client.cookies.get("tmp_csrf", "")}

        tests_resp = client.get(f"/api/v1/threats/{th_id}/tests")
        assert tests_resp.status_code == 200
        assert len(tests_resp.json()["items"]) >= 4

        downloaded: dict[str, bytes] = {}
        for fmt in ("otm", "mermaid", "svg", "drawio", "sarif", "pdf", "docx", "md", "tests"):
            c_res = client.post(
                f"/api/v1/versions/{ver_id}/exports",
                headers=hdrs,
                json={"format": fmt, "options": {"use_llm_summary": False}},
            )
            assert c_res.status_code == 202, f"{fmt} failed: {c_res.text}"
            eid = c_res.json()["job_id"]
            dl = client.get(f"/api/v1/exports/{eid}/download")
            assert dl.status_code == 200
            downloaded[fmt] = dl.content

        # Spot-check each format from HTTP download
        otm_rt = parse_otm_document(
            filename="export.otm", content=downloaded["otm"].decode("utf-8")
        )
        assert not otm_rt.unresolved
        assert any(n.attrs.get("tmp_provenance") for n in otm_rt.nodes)
        assert "UNCONFIRMED MODEL" in downloaded["md"].decode("utf-8")
        assert "not assessed" in downloaded["md"].decode("utf-8").lower()
        assert downloaded["pdf"].startswith(b"%PDF-1.")
        with zipfile.ZipFile(io.BytesIO(downloaded["tests"]), "r") as zf:
            znames = set(zf.namelist())
            assert any(n.startswith("authorization/") for n in znames)
            assert any(n.startswith("semgrep_rule/") for n in znames)
        sarif_doc = json.loads(downloaded["sarif"].decode("utf-8"))
        assert sarif_doc["version"] == "2.1.0"
        assert sarif_doc["runs"][0]["properties"]["tmp"]["model_version_id"] == str(ver_id)

    # Tenant B cannot see Tenant A's threat tests
    with TestClient(app) as client_b:
        assert (
            client_b.post(
                "/api/v1/auth/login",
                json={"email": "step24-b@example.com", "password": "ValidPass!2026"},
            ).status_code
            == 200
        )
        assert client_b.get(f"/api/v1/threats/{th_id}/tests").status_code == 404
