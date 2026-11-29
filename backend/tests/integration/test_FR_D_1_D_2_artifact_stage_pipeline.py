"""Step 21 integration tests: structured artifact parsing stage & PostgreSQL persistence.

Requirements: FR-D-1, FR-D-2, FR-M-1, FR-M-2, FR-A-6.
"""

from __future__ import annotations

import uuid
from pathlib import Path

from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.core.common.config import AppSettings, IngestLimits, load_settings
from tmp.core.common.db import create_session_factory, system_session, tenant_session
from tmp.core.common.ids import uuid7
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import FactStatus, Role, RunStatus
from tmp.core.model.orm import (
    EdgeORM,
    EvidenceORM,
    FactORM,
    GateItemORM,
    ModelVersionORM,
    NodeORM,
    RunORM,
    UserORM,
)
from tmp.core.model.project_service import ProjectService
from tmp.core.model.run_service import RunService
from tmp.workers.tasks import _make_worker_stage_handler

DRAWIO_XML = """<?xml version="1.0" encoding="UTF-8"?>
<mxfile host="app.diagrams.net">
  <diagram id="d1" name="Checkout">
    <mxGraphModel>
      <root>
        <mxCell id="0" />
        <mxCell id="1" parent="0" />
        <mxCell id="tz-core" value="Core Zone"
                style="swimlane;dashed=1;container=1;" vertex="1" parent="1" />
        <mxCell id="gw-api" value="Checkout API" style="rounded=1;" vertex="1" parent="tz-core" />
        <mxCell id="db-orders" value="Orders DB"
                style="shape=cylinder3;" vertex="1" parent="tz-core" />
        <mxCell id="shape-mystery" value="Opaque Gateway"
                style="shape=mxgraph.unknown_vendor.box;" vertex="1" parent="tz-core" />
        <mxCell id="flow-1" value="PGWire" edge="1"
                parent="tz-core" source="gw-api" target="db-orders" />
      </root>
    </mxGraphModel>
  </diagram>
</mxfile>
"""

OPENAPI_YAML = """openapi: "3.0.3"
info:
  title: Checkout API
  version: "1.0.0"
components:
  securitySchemes:
    oidcAuth:
      type: openIdConnect
      openIdConnectUrl: https://idp.example.com/.well-known/openid-configuration
  schemas:
    OrderPayload:
      type: object
      properties:
        order_id:
          type: string
        customer_email:
          type: string
paths:
  /orders/{order_id}:
    post:
      operationId: createOrder
      security:
        - oidcAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/OrderPayload"
      responses:
        "201":
          description: Created
"""

GRAPHQL_SDL = """directive @auth on FIELD_DEFINITION

type CustomerProfile {
  id: ID!
  email: String!
}

type Query {
  me: CustomerProfile! @auth
  auditLogs(tenant: ID!): String
}
"""


def _seed_user(engine: Engine, tenant_id: uuid.UUID, email: str, role: Role) -> uuid.UUID:
    factory = create_session_factory(engine)
    with system_session(factory) as session:
        user_id = uuid7()
        session.add(
            UserORM(
                id=user_id,
                tenant_id=tenant_id,
                email=email,
                name="Artifact Tester",
                password_hash=hash_password("ValidPass!2026"),
                role=role,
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
        }
    )


def test_FR_D_1_D_2_parse_artifacts_stage_persists_canonical_model_and_gate_items(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """Full PostgreSQL parse_artifacts stage persists diagram, OpenAPI & GraphQL with RLS."""
    settings = _settings_for(tmp_path)
    factory = create_session_factory(migrated_engine)
    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)
    analyst = _seed_user(migrated_engine, tenant.tenant_a, "arch-analyst@example.com", Role.ANALYST)

    project_svc = ProjectService(session_factory=factory, artifact_store=store, settings=settings)
    project = project_svc.create_project(
        tenant_id=tenant.tenant_a,
        name="Artifact Payments",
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
        filename="checkout.drawio",
        content_type="application/xml",
        content=DRAWIO_XML.encode("utf-8"),
        created_by=analyst,
    )
    project_svc.register_file_input(
        tenant_id=tenant.tenant_a,
        project_id=project.id,
        kind="openapi",
        approach="artifact",
        filename="openapi.yaml",
        content_type="application/yaml",
        content=OPENAPI_YAML.encode("utf-8"),
        created_by=analyst,
    )
    project_svc.register_file_input(
        tenant_id=tenant.tenant_a,
        project_id=project.id,
        kind="openapi",
        approach="artifact",
        filename="schema.graphql",
        content_type="text/plain",
        content=GRAPHQL_SDL.encode("utf-8"),
        created_by=analyst,
    )

    run_svc = RunService(
        session_factory=factory,
        settings=settings,
        stage_handler_factory=lambda tid, rid: _make_worker_stage_handler(
            settings, factory, tid, rid
        ),
    )
    started = run_svc.start_run(
        tenant_id=tenant.tenant_a,
        project_id=project.id,
        approach="artifact",
        actor_user_id=analyst,
    )
    assert started.status == RunStatus.QUEUED

    stage_dto = run_svc.execute_stage(
        tenant_id=tenant.tenant_a,
        run_id=started.id,
        stage="parse_artifacts",
    )
    assert stage_dto.status == "completed"
    assert stage_dto.counts["artifacts_parsed"] == 3
    assert stage_dto.counts["unresolved_shapes"] >= 1

    # Re-executing the stage is idempotent (NFR-6)
    stage_dto_again = run_svc.execute_stage(
        tenant_id=tenant.tenant_a,
        run_id=started.id,
        stage="parse_artifacts",
    )
    assert stage_dto_again.status == "completed"

    with tenant_session(factory, tenant.tenant_a) as session:
        run_row = session.scalar(select(RunORM).where(RunORM.id == started.id))
        assert run_row is not None
        assert run_row.result_version_id is not None

        version = session.scalar(
            select(ModelVersionORM).where(ModelVersionORM.id == run_row.result_version_id)
        )
        assert version is not None

        nodes = list(session.scalars(select(NodeORM).where(NodeORM.version_id == version.id)).all())
        node_keys = {n.stable_key for n in nodes}
        assert "trust_boundary:tz-core" in node_keys
        assert "component:gw-api" in node_keys
        assert "datastore:db-orders" in node_keys
        assert "artifact.unresolved_shape:shape-mystery" in node_keys
        assert "app.http_endpoint:POST /orders/{order_id}" in node_keys
        assert "entry_point.graphql:Query.me" in node_keys
        assert "entry_point.graphql:Query.auditLogs" in node_keys
        assert "data_asset:OrderPayload" in node_keys
        assert "data_asset:CustomerProfile" in node_keys

        edges = list(session.scalars(select(EdgeORM).where(EdgeORM.version_id == version.id)).all())
        edge_keys = {e.stable_key for e in edges}
        assert "contains:trust_boundary:tz-core->component:gw-api" in edge_keys
        assert "data_flow:component:gw-api->datastore:db-orders" in edge_keys
        assert (
            "data_flow:data_asset:OrderPayload->app.http_endpoint:POST /orders/{order_id}"
            in edge_keys
        )

        facts = list(session.scalars(select(FactORM).where(FactORM.version_id == version.id)).all())
        assert any(f.status == FactStatus.UNKNOWN and f.searched for f in facts)
        assert any(f.key == "authn.mechanism" and f.value == "oidc" for f in facts)

        evidences = list(
            session.scalars(
                select(EvidenceORM).where(EvidenceORM.owner_id.in_([n.id for n in nodes]))
            ).all()
        )
        diagram_refs = {ev.ref for ev in evidences if ev.kind == "diagram"}
        assert "checkout.drawio#gw-api" in diagram_refs
        assert "checkout.drawio#shape-mystery" in diagram_refs

        gate_items = list(
            session.scalars(select(GateItemORM).where(GateItemORM.version_id == version.id)).all()
        )
        assert len(gate_items) >= 1

    # RLS isolation: tenant_b observes zero artifact rows
    with tenant_session(factory, tenant.tenant_b) as session_b:
        assert session_b.scalars(select(NodeORM)).all() == []
        assert session_b.scalars(select(EvidenceORM)).all() == []
