"""Step 1 acceptance tests: migrations, RLS tenant isolation, and evidence constraints.

Requirements: FR-A-6, FR-M-1, NFR-14.
"""

from __future__ import annotations

import uuid

import pytest
from psycopg.errors import CheckViolation, InsufficientPrivilege
from sqlalchemy import Engine, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from tests.integration.conftest import TenantPair, list_public_tables

from tmp.core.common.db import (
    create_db_engine,
    create_session_factory,
    system_session,
    tenant_session,
)
from tmp.core.common.exceptions import ProvenanceValidationError
from tmp.core.common.ids import uuid7
from tmp.core.common.migrations import downgrade_database, upgrade_database
from tmp.core.kb.repositories import KBRepository
from tmp.core.llm.repositories import LLMCallRepository
from tmp.core.model.enums import (
    FactStatus,
    Layer,
    Role,
    RunStatus,
    Severity,
    SourceType,
    ThreatState,
    VerificationState,
)
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repositories import (
    ModelVersionRepository,
    PlatformRepository,
    ProjectRepository,
    RunRepository,
    TenantRepository,
    ThreatRepository,
    UserRepository,
)
from tmp.vuln.repositories import VulnRepository

CORE_AND_KB_TABLES = {
    "tenants",
    "users",
    "project_members",
    "api_tokens",
    "projects",
    "inputs",
    "runs",
    "run_inputs",
    "run_stages",
    "model_versions",
    "nodes",
    "edges",
    "facts",
    "evidence",
    "assumptions",
    "gate_items",
    "threats",
    "threat_targets",
    "threat_facts",
    "threat_tags",
    "controls_applied",
    "requirements",
    "test_cases",
    "comments",
    "audit_log",
    "llm_calls",
    "settings",
    "kb_sources",
    "kb_items",
    "kb_mappings",
    "rule_packs",
    "suppression_candidates",
    "notifications",
    "kb_import_revisions",
    "draft_rules",
    "tenant_keys",
}

VULN_TABLES = {
    "vuln_snapshots",
    "vuln_imports",
    "vuln_findings",
    "vuln_groups",
    "vuln_assessments",
    "vuln_decisions",
    "vuln_control_effectiveness",
    "vuln_exploit_intel",
}


def test_NFR_14_core_migrations_apply_and_rollback(postgres_url: str) -> None:
    """NFR-14: Core migrations apply cleanly without vuln_* tables and roll back to base."""
    downgrade_database(postgres_url, include_vuln=True, revision="base")
    engine = create_db_engine(postgres_url)
    try:
        assert list_public_tables(engine) == set()

        upgrade_database(postgres_url, include_vuln=False)
        tables = list_public_tables(engine)
        assert CORE_AND_KB_TABLES.issubset(tables)
        assert VULN_TABLES.isdisjoint(tables)

        downgrade_database(postgres_url, include_vuln=False, revision="base")
        assert list_public_tables(engine) == set()
    finally:
        engine.dispose()


def test_NFR_14_vuln_migrations_gated_by_feature_flag(postgres_url: str) -> None:
    """NFR-14: Vuln tables exist only when feature.vuln_context migration group is enabled."""
    downgrade_database(postgres_url, include_vuln=True, revision="base")
    engine = create_db_engine(postgres_url)
    try:
        upgrade_database(postgres_url, include_vuln=False)
        assert VULN_TABLES.isdisjoint(list_public_tables(engine))

        upgrade_database(postgres_url, include_vuln=True)
        tables = list_public_tables(engine)
        assert CORE_AND_KB_TABLES.issubset(tables)
        assert VULN_TABLES.issubset(tables)

        downgrade_database(postgres_url, include_vuln=True, revision="base")
        assert list_public_tables(engine) == set()
    finally:
        engine.dispose()


def test_FR_A_6_tenant_isolation_across_all_repositories(
    migrated_engine_with_vuln: Engine,
    tenant_with_vuln: TenantPair,
) -> None:
    """FR-A-6: Tenant B cannot read, mutate, or insert Tenant A rows via any repository or RLS."""
    factory = create_session_factory(migrated_engine_with_vuln)
    ta = tenant_with_vuln.tenant_a
    tb = tenant_with_vuln.tenant_b

    # Populate shared KB metadata via system session (insert + update)
    with system_session(factory) as sys_sess:
        kb = KBRepository(sys_sess)
        kb.upsert_source(id="CWE", name="CWE", version="4.13", license="MIT-like")
        kb.upsert_source(id="CWE", name="CWE", version="4.14", license="MIT-like")
        assert len(kb.list_sources()) == 1
        sys_sess.commit()

    # Populate every aggregate under Tenant A
    with tenant_session(factory, ta) as session:
        user_repo = UserRepository(session)
        proj_repo = ProjectRepository(session)
        run_repo = RunRepository(session)
        model_repo = ModelVersionRepository(session)
        threat_repo = ThreatRepository(session)
        plat_repo = PlatformRepository(session)
        llm_repo = LLMCallRepository(session)
        vuln_repo = VulnRepository(session)

        user_a = user_repo.create_user(
            email="alice@alpha.example",
            name="Alice",
            password_hash="argon2-placeholder",  # noqa: S106
            role=Role.SECURITY_LEAD,
        )
        token_a = user_repo.create_api_token(
            user_id=user_a.id,
            name="ci-token",
            token_hash="sha256-placeholder",  # noqa: S106
            scopes=["runs:write"],
        )
        project_a = proj_repo.create_project(
            kind="application",
            name="payments-api",
            created_by=user_a.id,
        )
        user_repo.add_project_member(project_id=project_a.id, user_id=user_a.id, role=Role.ADMIN)
        input_a = proj_repo.create_input(
            project_id=project_a.id,
            kind="repo",
            approach="code",
            sha256="a" * 64,
            size_bytes=1024,
            storage_uri="file:///data/a",
            created_by=user_a.id,
        )
        run_a = run_repo.create_run(
            project_id=project_a.id,
            approach="code",
            status=RunStatus.CREATED,
            config={"methodology": "stride"},
            created_by=user_a.id,
        )
        run_repo.attach_input(run_id=run_a.id, input_id=input_a.id)
        stage_a = run_repo.create_stage(
            run_id=run_a.id,
            stage="acquire",
            status="completed",
            input_hash="h1",
        )
        ver_a = model_repo.create_version(
            project_id=project_a.id,
            run_id=run_a.id,
            label="v1",
        )
        node_a = model_repo.create_node(
            version_id=ver_a.id,
            stable_key="app.http_endpoint:GET /accounts",
            type="app.http_endpoint",
            name="GET /accounts",
            content_hash="nh1",
            layer=Layer.APIS_INTEGRATIONS,
        )
        node_db = model_repo.create_node(
            version_id=ver_a.id,
            stable_key="datastore:accounts-db",
            type="datastore",
            name="accounts-db",
            content_hash="nh2",
            layer=Layer.DATA,
        )
        edge_a = model_repo.create_edge(
            version_id=ver_a.id,
            stable_key="data_flow:GET /accounts->accounts-db",
            type="data_flow",
            src_node_id=node_a.id,
            dst_node_id=node_db.id,
            content_hash="eh1",
        )
        fact_a = model_repo.create_fact(
            version_id=ver_a.id,
            subject_kind="node",
            subject_id=node_a.id,
            key="authn.required",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.95,
            status=FactStatus.PROPOSED,
            layer=Layer.IDENTITY_ACCESS,
            evidence=[EvidenceInput(kind="file", ref="app/routes.py", range={"start_line": 10})],
        )
        assumption_a = model_repo.create_assumption(
            version_id=ver_a.id,
            fact_id=fact_a.id,
            reason="Inferred from route decorator",
        )
        gate_a = model_repo.create_gate_item(
            run_id=run_a.id,
            version_id=ver_a.id,
            fact_id=fact_a.id,
            node_id=node_a.id,
            reason="Verify authn",
            priority=0.8,
        )
        threat_a = threat_repo.create_threat(
            project_id=project_a.id,
            version_id=ver_a.id,
            threat_key="tk-1",
            title="Broken auth",
            scenario="Unauthenticated access",
            layer=Layer.IDENTITY_ACCESS,
            state=ThreatState.PROPOSED,
            verification=VerificationState.VERIFIED,
            confidence=0.9,
            evidence=[EvidenceInput(kind="file", ref="app/routes.py", range={"start_line": 10})],
            target_links=[("node", node_a.id)],
            fact_ids=[fact_a.id],
            tags=[("STRIDE", "S")],
            controls=[("MIT-AUTHN-STRONG", "present", fact_a.id)],
        )
        req_a = threat_repo.create_requirement(
            project_id=project_a.id,
            threat_id=threat_a.id,
            title="Enforce authn",
        )
        tc_a = threat_repo.create_test_case(
            threat_id=threat_a.id,
            kind="authorization",
            title="Reject anonymous request",
            spec={"status": 401},
        )
        comment_a = threat_repo.create_comment(
            target_kind="threat",
            target_id=threat_a.id,
            author=user_a.id,
            body="Looks valid",
        )
        audit_a = plat_repo.append_audit(
            actor=user_a.id,
            action="project.created",
            target_kind="project",
            target_id=project_a.id,
            summary={"name": "payments-api"},
        )
        plat_repo.set_setting(key="retention", value={"days": 90})
        llm_a = llm_repo.record_call(
            run_id=run_a.id,
            stage="gap_fill",
            prompt_id="P-EXTRACT-SLICE",
            prompt_version="v1",
            model="test-model",
            job_class="extraction",
            tokens_in=100,
            tokens_out=50,
        )
        snap_a = vuln_repo.create_snapshot(
            project_id=project_a.id,
            source="platform_model",
            model_version_id=ver_a.id,
            content_hash="sh1",
        )
        imp_a = vuln_repo.create_import(
            snapshot_id=snap_a.id,
            tool="semgrep",
            format="sarif",
            sha256="b" * 64,
            imported_by=user_a.id,
        )
        grp_a = vuln_repo.create_group(root_cause_key="rc-1", title="SQLi")
        find_a = vuln_repo.create_finding(
            import_id=imp_a.id,
            group_id=grp_a.id,
            tool="semgrep",
            rule_id="sqli",
            severity=Severity.HIGH,
            fingerprint="fp-1",
        )
        assess_a = vuln_repo.create_assessment(
            group_id=grp_a.id,
            snapshot_id=snap_a.id,
            tier="act_now",
            original_severity=Severity.HIGH,
            factors={"reachable": True},
        )
        dec_a = vuln_repo.create_decision(
            assessment_id=assess_a.id,
            action="confirm",
            reason="Verified reachable",
        )
        vuln_repo.upsert_control_effectiveness(
            snapshot_id=snap_a.id,
            control_key="waf",
            attack_class="sqli",
            effectiveness="none",
            verified=True,
        )
        session.commit()

    # Verify Tenant B cannot read ANY of Tenant A's rows through ANY repository
    with tenant_session(factory, tb) as session_b:
        assert TenantRepository(session_b).get(ta) is None
        assert TenantRepository(session_b).get(tb) is not None
        assert UserRepository(session_b).get_user(user_a.id) is None
        assert UserRepository(session_b).list_users() == []
        assert UserRepository(session_b).get_api_token(token_a.id) is None
        assert UserRepository(session_b).list_project_members(project_a.id) == []
        assert ProjectRepository(session_b).get_project(project_a.id) is None
        assert ProjectRepository(session_b).list_projects() == []
        assert ProjectRepository(session_b).get_input(input_a.id) is None
        assert RunRepository(session_b).get_run(run_a.id) is None
        assert RunRepository(session_b).list_stages(run_a.id) == []
        assert stage_a.id is not None
        assert ModelVersionRepository(session_b).get_version(ver_a.id) is None
        assert ModelVersionRepository(session_b).list_nodes(ver_a.id) == []
        assert ModelVersionRepository(session_b).list_edges(ver_a.id) == []
        assert edge_a.id is not None
        assert ModelVersionRepository(session_b).list_facts(ver_a.id) == []
        assert ModelVersionRepository(session_b).list_evidence("fact", fact_a.id) == []
        assert ModelVersionRepository(session_b).list_assumptions(ver_a.id) == []
        assert assumption_a.id is not None
        assert ModelVersionRepository(session_b).list_gate_items(ver_a.id) == []
        assert gate_a.id is not None
        assert ThreatRepository(session_b).get_threat(threat_a.id) is None
        assert ThreatRepository(session_b).list_threats(ver_a.id) == []
        assert ThreatRepository(session_b).list_requirements(project_a.id) == []
        assert req_a.id is not None
        assert ThreatRepository(session_b).list_test_cases(threat_a.id) == []
        assert tc_a.id is not None
        assert ThreatRepository(session_b).list_comments("threat", threat_a.id) == []
        assert comment_a.id is not None
        assert PlatformRepository(session_b).list_audit() == []
        assert audit_a.id is not None
        assert PlatformRepository(session_b).get_setting("retention") is None
        assert LLMCallRepository(session_b).get_call(llm_a.id) is None
        assert LLMCallRepository(session_b).list_by_run(run_a.id) == []
        assert VulnRepository(session_b).get_snapshot(snap_a.id) is None
        assert VulnRepository(session_b).get_import(imp_a.id) is None
        assert VulnRepository(session_b).list_findings(imp_a.id) == []
        assert find_a.id is not None
        assert VulnRepository(session_b).get_group(grp_a.id) is None
        assert VulnRepository(session_b).get_assessment(assess_a.id) is None
        assert VulnRepository(session_b).list_decisions(assess_a.id) == []
        assert dec_a.id is not None
        assert VulnRepository(session_b).list_control_effectiveness(snap_a.id) == []
        assert KBRepository(session_b).get_source("CWE") is not None

        # Attempt cross-tenant raw INSERT with Tenant A's tenant_id while session is Tenant B
        with pytest.raises((ProgrammingError, IntegrityError)) as exc_info:
            session_b.execute(
                text(
                    "INSERT INTO projects (id, tenant_id, kind, name) "
                    "VALUES (:id, :tid, 'application', 'hijack')"
                ),
                {"id": uuid7(), "tid": ta},
            )
            session_b.flush()
        assert isinstance(exc_info.value.orig, InsufficientPrivilege)


def test_FR_M_1_db_constraint_evidence_required_unless_unknown(
    migrated_engine: Engine,
    tenant: TenantPair,
) -> None:
    """FR-M-1: Both repositories and PostgreSQL constraints reject facts/threats without evidence
    unless status is unknown with searched present; false controls also require searched.
    """
    factory = create_session_factory(migrated_engine)
    ta = tenant.tenant_a

    with tenant_session(factory, ta) as session:
        proj = ProjectRepository(session).create_project(kind="application", name="svc")
        ver = ModelVersionRepository(session).create_version(project_id=proj.id, label="v1")
        node = ModelVersionRepository(session).create_node(
            version_id=ver.id,
            stable_key="component:svc",
            type="component",
            name="svc",
            content_hash="h1",
        )
        session.commit()
        ver_id = ver.id
        node_id = node.id
        proj_id = proj.id

    # 1. Repository-level rejection before SQL
    with tenant_session(factory, ta) as session:
        repo = ModelVersionRepository(session)
        with pytest.raises(ProvenanceValidationError):
            repo.create_fact(
                version_id=ver_id,
                subject_kind="node",
                subject_id=node_id,
                key="authn.required",
                value=True,
                source_type=SourceType.DETERMINISTIC,
                confidence=0.9,
                status=FactStatus.PROPOSED,
                evidence=[],
            )
        with pytest.raises(ProvenanceValidationError):
            repo.create_fact(
                version_id=ver_id,
                subject_kind="node",
                subject_id=node_id,
                key="authn.required",
                value={"unknown": True},
                source_type=SourceType.DETERMINISTIC,
                confidence=0.2,
                status=FactStatus.UNKNOWN,
                evidence=[],
                searched=None,
            )

    # 2. Raw PostgreSQL constraint trigger rejects non-unknown fact without evidence at COMMIT
    with pytest.raises((IntegrityError, ProgrammingError)) as exc_info:
        with tenant_session(factory, ta) as session:
            session.execute(
                text(
                    "INSERT INTO facts (id, tenant_id, version_id, subject_kind, subject_id, "
                    "key, value, source_type, confidence, band, status) "
                    "VALUES (:id, :tid, :vid, 'node', :sid, 'authn.required', 'true'::jsonb, "
                    "'deterministic', 0.90, 'high', 'proposed')"
                ),
                {"id": uuid7(), "tid": ta, "vid": ver_id, "sid": node_id},
            )
            session.commit()
    assert isinstance(exc_info.value.orig, CheckViolation)

    # 3. Raw PostgreSQL CHECK rejects unknown fact without searched
    with pytest.raises((IntegrityError, ProgrammingError)) as exc_info:
        with tenant_session(factory, ta) as session:
            session.execute(
                text(
                    "INSERT INTO facts (id, tenant_id, version_id, subject_kind, subject_id, "
                    "key, value, source_type, confidence, band, status, searched) "
                    "VALUES (:id, :tid, :vid, 'node', :sid, 'authn.required', "
                    "CAST(:val AS jsonb), 'deterministic', 0.20, 'low', 'unknown', NULL)"
                ),
                {
                    "id": uuid7(),
                    "tid": ta,
                    "vid": ver_id,
                    "sid": node_id,
                    "val": '{"unknown": true}',
                },
            )
            session.commit()
    assert isinstance(exc_info.value.orig, CheckViolation)

    # 4. Raw PostgreSQL CHECK rejects absent (false) control with empty searched
    with pytest.raises((IntegrityError, ProgrammingError)) as exc_info:
        with tenant_session(factory, ta) as session:
            fid = uuid7()
            session.execute(
                text(
                    "INSERT INTO facts (id, tenant_id, version_id, subject_kind, subject_id, "
                    "key, value, source_type, confidence, band, status, searched) "
                    "VALUES (:id, :tid, :vid, 'node', :sid, 'rate_limit.present', "
                    "'false'::jsonb, 'deterministic', 0.80, 'high', 'proposed', '[]'::jsonb)"
                ),
                {"id": fid, "tid": ta, "vid": ver_id, "sid": node_id},
            )
            session.execute(
                text(
                    "INSERT INTO evidence (id, tenant_id, owner_kind, owner_id, kind, ref) "
                    "VALUES (:eid, :tid, 'fact', :oid, 'file', 'app.py')"
                ),
                {"eid": uuid7(), "tid": ta, "oid": fid},
            )
            session.commit()
    assert isinstance(exc_info.value.orig, CheckViolation)

    # 5. Unknown fact with searched[] and 0 evidence succeeds
    with tenant_session(factory, ta) as session:
        unknown_fact = ModelVersionRepository(session).create_fact(
            version_id=ver_id,
            subject_kind="node",
            subject_id=node_id,
            key="rate_limit.present",
            value={"unknown": True},
            source_type=SourceType.DETERMINISTIC,
            confidence=0.2,
            status=FactStatus.UNKNOWN,
            evidence=[],
            searched=["middleware", "gateway.yaml"],
        )
        session.commit()
        assert unknown_fact.status == FactStatus.UNKNOWN

    # 6. Threat without evidence fails at DB constraint trigger level
    with pytest.raises((IntegrityError, ProgrammingError)) as exc_info:
        with tenant_session(factory, ta) as session:
            session.execute(
                text(
                    "INSERT INTO threats (id, tenant_id, project_id, version_id, threat_key, "
                    "title, scenario, layer, state, verification, confidence) "
                    "VALUES (:id, :tid, :pid, :vid, 'tk-no-ev', 'No ev', 'Scenario', "
                    "'design_code', 'proposed', 'needs_info', 0.50)"
                ),
                {"id": uuid.uuid4(), "tid": ta, "pid": proj_id, "vid": ver_id},
            )
            session.commit()
    assert isinstance(exc_info.value.orig, CheckViolation)

    # 7. Deleting the last evidence row for a proposed fact fails at commit
    with tenant_session(factory, ta) as session:
        kept_fact = ModelVersionRepository(session).create_fact(
            version_id=ver_id,
            subject_kind="node",
            subject_id=node_id,
            key="authz.function_level_check",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.95,
            status=FactStatus.PROPOSED,
            evidence=[EvidenceInput(kind="file", ref="app/routes.py", range={"start_line": 22})],
        )
        session.commit()
        kept_fact_id = kept_fact.id

    with pytest.raises((IntegrityError, ProgrammingError)) as exc_info:
        with tenant_session(factory, ta) as session:
            session.execute(
                text("DELETE FROM evidence WHERE owner_kind = 'fact' AND owner_id = :fid"),
                {"fid": kept_fact_id},
            )
            session.commit()
    assert isinstance(exc_info.value.orig, CheckViolation)
