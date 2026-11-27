"""Step 14 TDD unit tests: gate priority scoring, impact classification, and queue ordering.

Requirements: FR-G-1, FR-G-2, FR-G-3, FR-G-4, FR-G-5.
"""

from __future__ import annotations

from tmp.core.common.ids import uuid7
from tmp.core.model.entities import Edge, Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.core.model.gate_service import compute_gate_priority, plan_gate_candidates
from tmp.core.model.provenance import EvidenceInput


def test_FR_G_1_priority_scoring_and_queue_ordering() -> None:
    """FR-G-1: Priority = impact * (1 - confidence); higher impact & lower conf rank first."""
    ver_id = uuid7()

    sys_node = Node(
        id=uuid7(),
        version_id=ver_id,
        stable_key="system:application",
        type="system",
        name="Application System",
        layer=Layer.BUSINESS_CONTEXT,
        content_hash="sys1",
    )
    tb_data = Node(
        id=uuid7(),
        version_id=ver_id,
        stable_key="trust_boundary:data-zone",
        type="trust_boundary",
        name="Data Zone",
        parent_node_id=sys_node.id,
        layer=Layer.DEPLOYMENT_ENV,
        content_hash="tb1",
    )
    internet = Node(
        id=uuid7(),
        version_id=ver_id,
        stable_key="trust_boundary:internet",
        type="trust_boundary",
        name="Internet Zone",
        parent_node_id=sys_node.id,
        layer=Layer.DEPLOYMENT_ENV,
        content_hash="tb0",
    )
    ep_public = Node(
        id=uuid7(),
        version_id=ver_id,
        stable_key="app.http_endpoint:POST /checkout",
        type="app.http_endpoint",
        name="POST /checkout",
        layer=Layer.APIS_INTEGRATIONS,
        attrs={"extraction_tier": "adapter"},
        content_hash="ep1",
    )
    db_pii = Node(
        id=uuid7(),
        version_id=ver_id,
        stable_key="datastore:orders_db",
        type="datastore",
        name="orders_db",
        parent_node_id=tb_data.id,
        layer=Layer.DATA,
        attrs={"sensitive": True},
        content_hash="db1",
    )
    app_comp = Node(
        id=uuid7(),
        version_id=ver_id,
        stable_key="component:application",
        type="component",
        name="Application Component",
        layer=Layer.DESIGN_CODE,
        content_hash="app1",
    )

    edges = [
        Edge(
            id=uuid7(),
            version_id=ver_id,
            stable_key="data_flow:trust_boundary:internet->app.http_endpoint:POST /checkout",
            type="data_flow",
            src_node_id=internet.id,
            dst_node_id=ep_public.id,
            attrs={"protocol": "http"},
            content_hash="e1",
        )
    ]

    low_conf_authn = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=ep_public.id,
        key="authn.required",
        value={"unknown": True},
        layer=Layer.IDENTITY_ACCESS,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="fastapi"),
            evidence=[],
            confidence=0.25,
            status=FactStatus.UNKNOWN,
            searched=["Depends(...)"],
        ),
    )
    pii_data_class = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=db_pii.id,
        key="data.classes",
        value=["pii", "financial"],
        layer=Layer.DATA,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="sql"),
            evidence=[EvidenceInput(kind="file", ref="models/order.py")],
            confidence=0.60,
            status=FactStatus.PROPOSED,
        ),
    )
    mismatch_fact = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=ep_public.id,
        key="api.spec_mismatch",
        value={"kind": "undocumented_in_spec"},
        layer=Layer.APIS_INTEGRATIONS,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="cross_source"),
            evidence=[EvidenceInput(kind="file", ref="app/routes.py")],
            confidence=0.50,
            status=FactStatus.PROPOSED,
        ),
    )
    high_conf_misc = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=app_comp.id,
        key="deps.pinned",
        value=True,
        layer=Layer.SUPPLY_CHAIN,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="inventory"),
            evidence=[EvidenceInput(kind="file", ref="requirements.txt")],
            confidence=0.95,
            status=FactStatus.PROPOSED,
        ),
    )
    already_locked = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=app_comp.id,
        key="deploy.runs_as_root",
        value=False,
        layer=Layer.DEPLOYMENT_ENV,
        locked=True,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.HUMAN, extractor="gate"),
            evidence=[EvidenceInput(kind="answer", ref="gate_item:1")],
            confidence=1.0,
            status=FactStatus.CONFIRMED,
            searched=["human_confirmed"],
        ),
    )

    p_high = compute_gate_priority(impact=0.95, confidence=0.25)
    p_low = compute_gate_priority(impact=0.50, confidence=0.95)
    assert p_high > p_low

    candidates = plan_gate_candidates(
        nodes=[sys_node, internet, tb_data, ep_public, db_pii, app_comp],
        edges=edges,
        facts=[high_conf_misc, low_conf_authn, pii_data_class, mismatch_fact, already_locked],
    )
    assert len(candidates) >= 4
    # Must be strictly ordered by descending priority
    priorities = [c.priority for c in candidates]
    assert priorities == sorted(priorities, reverse=True)

    # Top item should be low-confidence internet-facing authn fact (`0.95 * 0.75 = 0.713`)
    assert candidates[0].fact_id == low_conf_authn.id
    # Cross-source mismatch (`1.0 * 0.50 = 0.500`) and sensitive datastore must appear
    fact_ids_in_queue = {c.fact_id for c in candidates if c.fact_id is not None}
    node_ids_in_queue = {c.node_id for c in candidates if c.node_id is not None}
    assert mismatch_fact.id in fact_ids_in_queue
    assert pii_data_class.id in fact_ids_in_queue
    # Trust boundary node and internet-facing endpoint included cleanly
    assert tb_data.id in node_ids_in_queue
    assert ep_public.id in node_ids_in_queue
    # Human-locked fact must NOT reappear as an open gate item
    assert already_locked.id not in fact_ids_in_queue


def test_FR_G_1_edge_cases_sensitive_datastore_and_internet_exposure_fact() -> None:
    """FR-G-1: Detect sensitive datastores via data.classes and exposure via deploy.exposure."""
    ver_id = uuid7()
    ds_node = Node(
        id=uuid7(),
        version_id=ver_id,
        stable_key="datastore:users_db",
        type="datastore",
        name="users_db",
        layer=Layer.DATA,
        content_hash="ds1",
    )
    svc_node = Node(
        id=uuid7(),
        version_id=ver_id,
        stable_key="app.http_endpoint:GET /health",
        type="app.http_endpoint",
        name="GET /health",
        layer=Layer.APIS_INTEGRATIONS,
        content_hash="ep2",
    )
    sens_fact = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=ds_node.id,
        key="data.classes",
        value=["credentials"],
        layer=Layer.DATA,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="schema"),
            evidence=[EvidenceInput(kind="file", ref="db/schema.sql")],
            confidence=0.65,
            status=FactStatus.PROPOSED,
        ),
    )
    exp_fact = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=svc_node.id,
        key="deploy.exposure",
        value="internet",
        layer=Layer.DEPLOYMENT_ENV,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="k8s"),
            evidence=[EvidenceInput(kind="file", ref="k8s/ingress.yaml")],
            confidence=0.75,
            status=FactStatus.PROPOSED,
        ),
    )
    unk_fact = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=svc_node.id,
        key="custom.unknown_attr",
        value={"unknown": True},
        layer=Layer.DESIGN_CODE,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="generic"),
            evidence=[],
            confidence=0.4,
            status=FactStatus.UNKNOWN,
            searched=["AST scan"],
        ),
    )

    candidates = plan_gate_candidates(
        nodes=[ds_node, svc_node],
        edges=[],
        facts=[sens_fact, exp_fact, unk_fact],
    )
    by_fact = {c.fact_id: c for c in candidates if c.fact_id is not None}
    assert sens_fact.id in by_fact and "Sensitive datastore" in by_fact[sens_fact.id].reason
    assert exp_fact.id in by_fact
    assert unk_fact.id in by_fact
    assert compute_gate_priority(impact=2.0, confidence=-1.0) == 1.0
