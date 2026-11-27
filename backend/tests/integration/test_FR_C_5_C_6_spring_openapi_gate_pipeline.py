"""Step 10 integration tests: Spring Boot, generic-only OpenAPI, and gate mismatch items.

Requirements: FR-C-5, FR-C-6, FR-C-11, FR-M-5.
"""

from __future__ import annotations

import io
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
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.model.auth import hash_password
from tmp.core.model.entities import Edge, Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import Role
from tmp.core.model.orm import (
    EdgeORM,
    EvidenceORM,
    FactORM,
    GateItemORM,
    ModelVersionORM,
    NodeORM,
    RunORM,
)
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.core.model.repositories import UserRepository
from tmp.core.model.validator import validate_model_consistency
from tmp.ingestion.code.stage import (
    execute_acquire_stage,
    execute_adapters_stage,
    execute_inventory_stage,
)
from tmp.workers.dispatcher import InProcessStageDispatcher


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _test_settings(postgres_url: str, tmp_dir: Path) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_dir / "artifacts").as_uri(),
            "budgets": BudgetSettings(run_token_budget=200000, run_cost_budget_usd=5.0),
            "ingest_limits": IngestLimits(
                max_size_mb=2,
                max_files=100,
                max_depth=8,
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


def _assert_version_consistent(session: object, version_id: uuid.UUID) -> None:
    from sqlalchemy.orm import Session

    assert isinstance(session, Session)
    node_orms = list(session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all())
    edge_orms = list(session.scalars(select(EdgeORM).where(EdgeORM.version_id == version_id)).all())
    fact_orms = list(session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all())
    ev_rows = list(
        session.scalars(
            select(EvidenceORM).where(
                EvidenceORM.owner_kind == "fact",
                EvidenceORM.owner_id.in_([f.id for f in fact_orms]),
            )
        ).all()
    )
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


def _run_ingestion_pipeline(
    *,
    client: TestClient,
    csrf: str,
    proj_id: str,
    zip_name: str,
    zip_bytes: bytes,
    factory: object,
    store: FilesystemArtifactStore,
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_svc: object,
) -> uuid.UUID:
    from sqlalchemy.orm import Session, sessionmaker

    from tmp.core.model.run_service import RunService

    assert isinstance(factory, sessionmaker)
    assert isinstance(run_svc, RunService)

    up = client.post(
        f"/api/v1/projects/{proj_id}/inputs",
        headers={"X-CSRF-Token": csrf},
        data={"kind": "zip", "approach": "code"},
        files={"file": (zip_name, zip_bytes, "application/zip")},
    )
    assert up.status_code == 201
    run_id = uuid.UUID(
        client.post(
            f"/api/v1/projects/{proj_id}/runs",
            headers={"X-CSRF-Token": csrf},
            json={"approach": "code", "input_ids": [up.json()["id"]]},
        ).json()["run_id"]
    )
    assert (
        run_svc.execute_stage(
            tenant_id=tenant_id,
            run_id=run_id,
            stage="acquire",
            handler=lambda _s, ih: execute_acquire_stage(
                session_factory=factory,
                artifact_store=store,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=ih,
            ),
        ).status
        == "completed"
    )
    assert (
        run_svc.execute_stage(
            tenant_id=tenant_id,
            run_id=run_id,
            stage="inventory",
            handler=lambda _s, ih: execute_inventory_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=ih,
            ),
        ).status
        == "completed"
    )
    assert (
        run_svc.execute_stage(
            tenant_id=tenant_id,
            run_id=run_id,
            stage="adapters",
            handler=lambda _s, ih: execute_adapters_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=ih,
            ),
        ).status
        == "completed"
    )
    _ = Session
    return run_id


def test_FR_C_5_C_6_spring_boot_openapi_generic_tier_and_gate_mismatches(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-C-5, FR-C-6: Spring Boot, OpenAPI-only generic tier, and code-vs-spec gate items."""
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        UserRepository(session).create_user(
            email="ana@alpha.example",
            name="analyst",
            password_hash=hash_password("pw-ana-1234"),
            role=Role.ANALYST,
        )
        session.commit()

    db_url = migrated_engine.url.render_as_string(hide_password=False)
    settings = _test_settings(db_url, tmp_path)
    app = create_app(settings)
    app.state.runtime.run_service.set_dispatcher(InProcessStageDispatcher(auto_run=False))
    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)

    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "ana@alpha.example", "password": "pw-ana-1234"},
    )
    csrf = login.cookies["tmp_csrf"]
    proj_id = client.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf},
        json={"kind": "application", "name": "polyglot-suite", "approach": "code"},
    ).json()["id"]

    # 1. OpenAPI-only repository yields generic-tier endpoints and 100% generic_pct coverage
    openapi_zip = _make_zip_bytes(
        {
            "openapi.yaml": (
                b"openapi: 3.0.3\n"
                b"info:\n"
                b"  title: Gateway\n"
                b"  version: '1'\n"
                b"paths:\n"
                b"  /health:\n"
                b"    get:\n"
                b"      security: []\n"
                b"  /orders:\n"
                b"    post:\n"
                b"      responses:\n"
                b"        '201': {description: ok}\n"
            )
        }
    )
    r_openapi = _run_ingestion_pipeline(
        client=client,
        csrf=csrf,
        proj_id=proj_id,
        zip_name="openapi.zip",
        zip_bytes=openapi_zip,
        factory=factory,
        store=store,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_svc=app.state.runtime.run_service,
    )
    cov_openapi = client.get(f"/api/v1/runs/{r_openapi}/coverage-report").json()
    assert cov_openapi["generic_pct"] == 100.0
    assert cov_openapi["adapter_pct"] == 0.0

    with tenant_session(factory, tenant.tenant_a) as session:
        run_row = session.scalar(select(RunORM).where(RunORM.id == r_openapi))
        assert run_row is not None and run_row.result_version_id is not None
        ep_nodes = list(
            session.scalars(
                select(NodeORM).where(
                    NodeORM.version_id == run_row.result_version_id,
                    NodeORM.type == "app.http_endpoint",
                )
            ).all()
        )
        assert len(ep_nodes) == 2
        assert all(n.attrs.get("extraction_tier") == "generic" for n in ep_nodes)
        _assert_version_consistent(session, run_row.result_version_id)

    # 2. Spring Boot controller + mismatched OpenAPI creates candidate fact + open GateItemORM
    spring_mismatch_zip = _make_zip_bytes(
        {
            "src/main/java/com/acme/Api.java": (
                b"import org.springframework.web.bind.annotation.*;\n"
                b"import org.springframework.security.access.prepost.PreAuthorize;\n"
                b"@RestController\n"
                b"public class Api {\n"
                b'    @PreAuthorize("isAuthenticated()")\n'
                b'    @PostMapping("/pay")\n'
                b'    public String pay() { return "ok"; }\n'
                b"}\n"
            ),
            "openapi.yaml": (
                b"openapi: 3.0.3\n"
                b"info:\n"
                b"  title: Pay\n"
                b"  version: '1'\n"
                b"paths:\n"
                b"  /pay:\n"
                b"    post:\n"
                b"      security: []\n"
                b"  /spec-only:\n"
                b"    delete:\n"
                b"      responses: {'204': {description: ok}}\n"
            ),
        }
    )
    r_spring = _run_ingestion_pipeline(
        client=client,
        csrf=csrf,
        proj_id=proj_id,
        zip_name="spring.zip",
        zip_bytes=spring_mismatch_zip,
        factory=factory,
        store=store,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_svc=app.state.runtime.run_service,
    )
    with tenant_session(factory, tenant.tenant_a) as session:
        run_row = session.scalar(select(RunORM).where(RunORM.id == r_spring))
        assert run_row is not None and run_row.result_version_id is not None
        ver = session.scalar(
            select(ModelVersionORM).where(ModelVersionORM.id == run_row.result_version_id)
        )
        assert ver is not None
        assert ver.coverage_report["adapter_pct"] == 50.0
        assert ver.coverage_report["generic_pct"] == 50.0
        gate_items = list(
            session.scalars(select(GateItemORM).where(GateItemORM.version_id == ver.id)).all()
        )
        assert len(gate_items) >= 2
        assert all(g.state == "open" for g in gate_items)
        _assert_version_consistent(session, ver.id)
