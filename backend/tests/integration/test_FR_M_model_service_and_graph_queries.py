"""Step 4 integration tests: immutable versions, locked fact upsert, recursive CTE graph queries.

Requirements: FR-M-1, FR-M-2, FR-M-3, FR-M-5.
"""

from __future__ import annotations

import pytest
from sqlalchemy import Engine
from tests.integration.conftest import TenantPair

from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.exceptions import ConflictError
from tmp.core.model.enums import FactStatus, Layer, NodeType, SourceType
from tmp.core.model.graph_queries import GraphQueryService
from tmp.core.model.hashing import is_unknown_value
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repositories import ProjectRepository
from tmp.core.model.service import ModelService


def test_FR_M_3_immutable_version_locked_fact_upsert_and_unknown_round_trip(
    migrated_engine: Engine,
    tenant: TenantPair,
) -> None:
    """FR-M-2, FR-M-3: Versions preserve human-locked facts across re-runs, reject edits on
    confirmed immutable versions, and round-trip unknown values cleanly.
    """
    factory = create_session_factory(migrated_engine)
    ta = tenant.tenant_a
    ev = [EvidenceInput(kind="file", ref="app/routes.py", range={"start_line": 10, "end_line": 20})]

    with tenant_session(factory, ta) as session:
        proj = ProjectRepository(session).create_project(kind="application", name="payments")
        svc = ModelService(session)
        v1 = svc.create_version(project_id=proj.id, label="v1")
        node_ep = svc.upsert_node(
            version_id=v1.id,
            node_type="app.http_endpoint",
            identity="GET /accounts/{id}",
            name="GET /accounts/{id}",
            layer=Layer.APIS_INTEGRATIONS,
        )
        # Automated extractor proposes authn.required=False
        r1 = svc.upsert_fact(
            version_id=v1.id,
            subject_kind="node",
            subject_id=node_ep.id,
            key="authn.required",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.6,
            status=FactStatus.PROPOSED,
            evidence=ev,
            searched=["middleware"],
            layer=Layer.IDENTITY_ACCESS,
        )
        assert r1.skipped_locked is False

        # Human locks authn.required=True
        r2 = svc.upsert_fact(
            version_id=v1.id,
            subject_kind="node",
            subject_id=node_ep.id,
            key="authn.required",
            value=True,
            source_type=SourceType.HUMAN,
            confidence=1.0,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="answer", ref="gate:1")],
            layer=Layer.IDENTITY_ACCESS,
            lock=True,
        )
        assert r2.fact.locked is True

        # Unknown fact persists without evidence when searched[] is present
        r_unk = svc.upsert_fact(
            version_id=v1.id,
            subject_kind="node",
            subject_id=node_ep.id,
            key="authz.object_level_check",
            value={"unknown": True},
            source_type=SourceType.DETERMINISTIC,
            confidence=0.2,
            status=FactStatus.UNKNOWN,
            evidence=[],
            searched=["service_layer", "decorators"],
            layer=Layer.IDENTITY_ACCESS,
        )
        assert is_unknown_value(r_unk.fact.value) is True

        # Completeness computed and stored on version; seal v1 as confirmed immutable
        completeness = svc.refresh_completeness(version_id=v1.id)
        assert completeness.layers[Layer.IDENTITY_ACCESS].evidence_count >= 1
        svc.confirm_version(version_id=v1.id)
        session.commit()
        proj_id = proj.id
        v1_id = v1.id
        ep_stable = node_ep.stable_key

    # Mutating a confirmed immutable version is rejected
    with tenant_session(factory, ta) as session:
        svc = ModelService(session)
        with pytest.raises(ConflictError):
            svc.upsert_node(
                version_id=v1_id,
                node_type=NodeType.COMPONENT.value,
                identity="new-svc",
                name="new-svc",
            )

    # Create v2 from v1: locked human fact carries forward and cannot be overwritten by LLM/det
    with tenant_session(factory, ta) as session:
        svc = ModelService(session)
        v2 = svc.create_version(project_id=proj_id, parent_id=v1_id, label="v2")
        node_ep_v2 = svc.upsert_node(
            version_id=v2.id,
            node_type="app.http_endpoint",
            identity="GET /accounts/{id}",
            name="GET /accounts/{id}",
            layer=Layer.APIS_INTEGRATIONS,
        )
        carried = svc.carry_forward_locked_facts(parent_version_id=v1_id, new_version_id=v2.id)
        assert carried == 1

        # Automated LLM tries to overwrite the locked fact -> preserved unchanged
        llm_attempt = svc.upsert_fact(
            version_id=v2.id,
            subject_kind="node",
            subject_id=node_ep_v2.id,
            key="authn.required",
            value=False,
            source_type=SourceType.LLM,
            confidence=0.8,
            status=FactStatus.PROPOSED,
            evidence=ev,
            searched=["slice"],
            layer=Layer.IDENTITY_ACCESS,
        )
        assert llm_attempt.skipped_locked is True
        assert llm_attempt.fact.value is True
        assert llm_attempt.fact.source_type == SourceType.HUMAN
        assert llm_attempt.fact.first_seen_version == v1_id
        assert llm_attempt.fact.last_seen_version == v2.id
        assert ep_stable == node_ep_v2.stable_key


def test_FR_M_5_recursive_cte_graph_queries_on_fixture_graph(
    migrated_engine: Engine,
    tenant: TenantPair,
) -> None:
    """FR-M-5: Recursive CTE graph queries resolve reachability, paths (with cycles),
    trust-boundary crossings, and enforce tenant isolation.
    """
    factory = create_session_factory(migrated_engine)
    ta = tenant.tenant_a
    tb = tenant.tenant_b

    with tenant_session(factory, ta) as session:
        proj = ProjectRepository(session).create_project(kind="application", name="shop")
        svc = ModelService(session)
        ver = svc.create_version(project_id=proj.id, label="v1")

        tb_net = svc.upsert_node(
            version_id=ver.id,
            node_type=NodeType.TRUST_BOUNDARY.value,
            identity="internet",
            name="Internet",
        )
        tb_app = svc.upsert_node(
            version_id=ver.id,
            node_type=NodeType.TRUST_BOUNDARY.value,
            identity="app-zone",
            name="App Zone",
        )
        tb_db = svc.upsert_node(
            version_id=ver.id,
            node_type=NodeType.TRUST_BOUNDARY.value,
            identity="db-zone",
            name="DB Zone",
        )

        actor = svc.upsert_node(
            version_id=ver.id,
            node_type=NodeType.ACTOR.value,
            identity="customer",
            name="Customer",
            parent_node_id=tb_net.id,
        )
        ep = svc.upsert_node(
            version_id=ver.id,
            node_type="app.http_endpoint",
            identity="GET /orders",
            name="GET /orders",
            parent_node_id=tb_app.id,
        )
        svc_orders = svc.upsert_node(
            version_id=ver.id,
            node_type=NodeType.COMPONENT.value,
            identity="svc-orders",
            name="svc-orders",
            parent_node_id=tb_app.id,
        )
        svc_ledger = svc.upsert_node(
            version_id=ver.id,
            node_type=NodeType.COMPONENT.value,
            identity="svc-ledger",
            name="svc-ledger",
            parent_node_id=tb_app.id,
        )
        db = svc.upsert_node(
            version_id=ver.id,
            node_type=NodeType.DATASTORE.value,
            identity="orders-db",
            name="orders-db",
            parent_node_id=tb_db.id,
        )
        orphan_batch = svc.upsert_node(
            version_id=ver.id,
            node_type=NodeType.COMPONENT.value,
            identity="orphan-batch",
            name="orphan-batch",
            parent_node_id=tb_app.id,
        )

        # Flows including a cycle (svc_ledger -> svc_orders)
        svc.upsert_edge(
            version_id=ver.id,
            edge_type="data_flow",
            src_node_id=actor.id,
            dst_node_id=ep.id,
        )
        svc.upsert_edge(
            version_id=ver.id,
            edge_type="call",
            src_node_id=ep.id,
            dst_node_id=svc_orders.id,
        )
        svc.upsert_edge(
            version_id=ver.id,
            edge_type="call",
            src_node_id=svc_orders.id,
            dst_node_id=svc_ledger.id,
        )
        svc.upsert_edge(
            version_id=ver.id,
            edge_type="call",
            src_node_id=svc_ledger.id,
            dst_node_id=svc_orders.id,
        )
        svc.upsert_edge(
            version_id=ver.id,
            edge_type="data_flow",
            src_node_id=svc_ledger.id,
            dst_node_id=db.id,
        )
        session.commit()

        gq = GraphQueryService(session)
        reachable = gq.reachable_nodes(version_id=ver.id, start_node_id=actor.id)
        reachable_ids = {r.node_id for r in reachable}
        assert reachable_ids == {ep.id, svc_orders.id, svc_ledger.id, db.id}
        assert orphan_batch.id not in reachable_ids

        # Multi-hop path existence
        paths = gq.find_paths(version_id=ver.id, src_node_id=actor.id, dst_node_id=db.id)
        assert len(paths) >= 1
        assert paths[0].node_ids == [actor.id, ep.id, svc_orders.id, svc_ledger.id, db.id]
        assert gq.path_exists(version_id=ver.id, src_node_id=actor.id, dst_node_id=db.id) is True
        assert (
            gq.path_exists(version_id=ver.id, src_node_id=actor.id, dst_node_id=orphan_batch.id)
            is False
        )

        # Trust-boundary crossings exclude intra-zone calls
        crossings = gq.boundary_crossings(version_id=ver.id)
        crossing_pairs = {(c.src_node_id, c.dst_node_id) for c in crossings}
        assert crossing_pairs == {(actor.id, ep.id), (svc_ledger.id, db.id)}
        ver_id = ver.id
        actor_id = actor.id

    # Tenant B sees empty results for Tenant A's version via RLS
    with tenant_session(factory, tb) as session_b:
        gq_b = GraphQueryService(session_b)
        assert gq_b.reachable_nodes(version_id=ver_id, start_node_id=actor_id) == []
        assert gq_b.boundary_crossings(version_id=ver_id) == []
