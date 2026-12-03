"""Step 32 integration test: Visio/Lucidchart artifact stage + Cloud rule pack in PostgreSQL.

Requirements: FR-D-4, FR-T-1, FR-A-6.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair
from tests.unit.test_FR_D_4_cloud_pack_and_diagrams import (
    LUCID_JSON_FIXTURE,
    SAMPLE_VSDX_PAGE,
    _make_vsdx_bytes,
)

from tmp.core.common.config import AppSettings, load_settings
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import FactStatus, Layer, Role, RunStatus, SourceType
from tmp.core.model.orm import FactORM, NodeORM
from tmp.core.model.project_service import ProjectService
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_model import ModelVersionRepository
from tmp.core.model.repos_project import RunRepository
from tmp.core.model.repositories import UserRepository
from tmp.core.model.run_service import RunService
from tmp.engine.candidates import generate_candidates_for_run
from tmp.workers.tasks import _make_worker_stage_handler


def test_FR_D_4_visio_and_lucidchart_stage_and_cloud_rule_candidates_pg(
    migrated_engine: Engine,
    postgres_url: str,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-D-4 + Cloud pack: .vsdx & Lucidchart inputs parse into PG and fire CLD-* candidates."""
    settings: AppSettings = load_settings().model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_path / "artifacts").as_uri(),
        }
    )
    factory = create_session_factory(migrated_engine)
    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)

    with tenant_session(factory, tenant.tenant_a) as session:
        user = UserRepository(session).create_user(
            email="cloud32@tenant-a.test",
            name="Cloud Architect",
            password_hash=hash_password("Cloud32!Pass"),
            role=Role.ADMIN,
        )
        session.commit()
        user_id = user.id

    proj_svc = ProjectService(settings=settings, session_factory=factory, artifact_store=store)
    run_svc = RunService(
        settings=settings,
        session_factory=factory,
        stage_handler_factory=lambda tid, rid: _make_worker_stage_handler(
            settings, factory, tid, rid
        ),
    )

    proj = proj_svc.create_project(
        tenant_id=tenant.tenant_a,
        created_by=user_id,
        creator_role=Role.ADMIN,
        kind="application",
        name="cloud-payments",
        purpose="Cloud diagram evaluation",
        methodology="stride",
        taxonomies=["cwe", "attack"],
    )
    proj_svc.register_file_input(
        tenant_id=tenant.tenant_a,
        project_id=proj.id,
        kind="diagram",
        approach="artifact",
        filename="cloud_arch.vsdx",
        content_type="application/vnd.ms-visio.drawing.main+xml",
        content=_make_vsdx_bytes(SAMPLE_VSDX_PAGE),
        created_by=user_id,
    )
    proj_svc.register_file_input(
        tenant_id=tenant.tenant_a,
        project_id=proj.id,
        kind="diagram",
        approach="artifact",
        filename="cloud_ingest.lucid.json",
        content_type="application/json",
        content=json.dumps(LUCID_JSON_FIXTURE).encode("utf-8"),
        created_by=user_id,
    )

    started = run_svc.start_run(
        tenant_id=tenant.tenant_a,
        project_id=proj.id,
        approach="artifact",
        actor_user_id=user_id,
    )
    stage_res = run_svc.execute_stage(
        tenant_id=tenant.tenant_a,
        run_id=started.id,
        stage="parse_artifacts",
    )
    assert stage_res.status == "completed"
    assert stage_res.counts["artifacts_parsed"] == 2
    assert stage_res.counts["unresolved_shapes"] == 2

    with tenant_session(factory, tenant.tenant_a) as session:
        run_row = RunRepository(session).get_run(started.id)
        assert run_row is not None and run_row.result_version_id is not None
        ver_id = run_row.result_version_id
        nodes = list(session.scalars(select(NodeORM).where(NodeORM.version_id == ver_id)).all())
        node_by_key = {n.stable_key: n for n in nodes}
        assert "datastore:db-s3" in node_by_key
        assert "component:sh-svc" in node_by_key

        # Seed verified cloud deployment facts on parsed datastore & service to fire CLD-* rules
        mrepo = ModelVersionRepository(session)
        s3_node = node_by_key["datastore:db-s3"]
        svc_node = node_by_key["component:sh-svc"]
        mrepo.create_fact(
            version_id=ver_id,
            subject_kind="node",
            subject_id=s3_node.id,
            key="deploy.exposure",
            value="internet",
            source_type=SourceType.HUMAN,
            confidence=1.0,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="diagram", ref="cloud_arch.vsdx#db-s3")],
        )
        mrepo.create_fact(
            version_id=ver_id,
            subject_kind="node",
            subject_id=s3_node.id,
            key="data.encrypted_at_rest",
            value=False,
            searched=["terraform.aws_s3_bucket_server_side_encryption_configuration"],
            source_type=SourceType.DETERMINISTIC,
            confidence=0.95,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="diagram", ref="cloud_arch.vsdx#db-s3")],
            layer=Layer.DATA,
        )
        mrepo.create_fact(
            version_id=ver_id,
            subject_kind="node",
            subject_id=svc_node.id,
            key="deploy.hosting",
            value="k8s",
            source_type=SourceType.HUMAN,
            confidence=1.0,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="diagram", ref="cloud_ingest.lucid.json#sh-svc")],
            layer=Layer.DEPLOYMENT_ENV,
        )
        mrepo.create_fact(
            version_id=ver_id,
            subject_kind="node",
            subject_id=svc_node.id,
            key="deploy.runtime_identity_privileges",
            value=["s3:*"],
            source_type=SourceType.HUMAN,
            confidence=1.0,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="diagram", ref="cloud_ingest.lucid.json#sh-svc")],
            layer=Layer.DEPLOYMENT_ENV,
        )
        _ = RunStatus, FactORM, uuid
        session.commit()

        cand_res = generate_candidates_for_run(
            session=session, run_id=started.id, version_id=ver_id
        )
        rule_ids = {c.rule_id for c in cand_res.candidates}
        assert "CLD-STG-001" in rule_ids
        assert "CLD-IAM-001" in rule_ids
        assert any(t.scheme == "ATT&CK-Cloud" for c in cand_res.candidates for t in c.tags)
