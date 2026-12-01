"""Step 23 TDD unit tests for FR-M-4, FR-M-7, FR-R-4 (version diff & incremental scope).

Requirements: FR-M-4, FR-M-7, FR-R-4.
Accept checks (11-BUILD-PLAN.md Step 23):
- Diff by stable key and hash: added, changed, removed nodes, facts, and threats
  (including new, changed, resolved, and reopened threats).
- Incremental refresh scope excludes unchanged nodes so they are not re-sent to the LLM.
"""

from __future__ import annotations

import uuid

from tmp.core.model.diff import (
    DiffEdgeSnapshot,
    DiffFactSnapshot,
    DiffNodeSnapshot,
    DiffThreatSnapshot,
    ModelDiffInput,
    compute_incremental_node_scope,
    compute_model_diff,
)
from tmp.core.model.entities import Edge, Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import (
    FactStatus,
    Layer,
    Severity,
    SourceType,
    ThreatState,
    VerificationState,
)
from tmp.core.model.provenance import EvidenceInput
from tmp.engine.slicer import build_reasoning_slices


def _node_snap(
    key: str,
    *,
    name: str,
    node_type: str = "component",
    content_hash: str,
    attrs: dict[str, object] | None = None,
) -> DiffNodeSnapshot:
    return DiffNodeSnapshot(
        stable_key=key,
        node_type=node_type,
        name=name,
        layer=Layer.DESIGN_CODE,
        attrs=dict(attrs or {}),
        content_hash=content_hash,
    )


def test_FR_M_4_R_4_diff_by_stable_key_and_hash_detects_all_changes() -> None:
    """FR-M-4 & FR-R-4: Diff matches exact fixture expectations across nodes, facts, and threats."""
    a_in = ModelDiffInput(
        version_id=uuid.uuid4(),
        nodes=[
            _node_snap("component:auth", name="Auth Service", content_hash="h-auth-1"),
            _node_snap(
                "component:checkout",
                name="Checkout API",
                content_hash="h-chk-1",
                attrs={"framework": "fastapi"},
            ),
            _node_snap(
                "datastore:legacy_db",
                name="Legacy DB",
                node_type="datastore",
                content_hash="h-leg-1",
            ),
        ],
        edges=[
            DiffEdgeSnapshot(
                stable_key="data_flow:component:auth->component:checkout",
                edge_type="data_flow",
                src_stable_key="component:auth",
                dst_stable_key="component:checkout",
                attrs={"protocol": "HTTP"},
                content_hash="e-1",
            )
        ],
        facts=[
            DiffFactSnapshot(
                subject_kind="node",
                subject_ref="component:auth",
                key="authn.required",
                value=True,
                status=FactStatus.CONFIRMED,
                confidence=1.0,
                source_type=SourceType.HUMAN,
            ),
            DiffFactSnapshot(
                subject_kind="node",
                subject_ref="component:checkout",
                key="rate_limit.present",
                value=False,
                status=FactStatus.PROPOSED,
                confidence=0.8,
                source_type=SourceType.DETERMINISTIC,
            ),
            DiffFactSnapshot(
                subject_kind="node",
                subject_ref="datastore:legacy_db",
                key="data.encrypted_at_rest",
                value=True,
                status=FactStatus.CONFIRMED,
                confidence=0.9,
                source_type=SourceType.DETERMINISTIC,
            ),
        ],
        threats=[
            DiffThreatSnapshot(
                threat_key="tk-unchanged",
                title="Token expiry check",
                layer=Layer.IDENTITY_ACCESS,
                state=ThreatState.ACCEPTED,
                verification=VerificationState.VERIFIED,
                confidence=0.9,
                risk_level=Severity.MEDIUM,
                risk_score=6.0,
            ),
            DiffThreatSnapshot(
                threat_key="tk-changed",
                title="Checkout BOLA",
                layer=Layer.APIS_INTEGRATIONS,
                state=ThreatState.PROPOSED,
                verification=VerificationState.PLAUSIBLE,
                confidence=0.7,
                risk_level=Severity.MEDIUM,
                risk_score=6.0,
            ),
            DiffThreatSnapshot(
                threat_key="tk-gone",
                title="Legacy plaintext connection",
                layer=Layer.DATA,
                state=ThreatState.ACCEPTED,
                verification=VerificationState.VERIFIED,
                confidence=0.85,
                risk_level=Severity.HIGH,
                risk_score=12.0,
            ),
            DiffThreatSnapshot(
                threat_key="tk-fixed",
                title="Rate limit gap",
                layer=Layer.OPERATIONS,
                state=ThreatState.PROPOSED,
                verification=VerificationState.VERIFIED,
                confidence=0.8,
                risk_level=Severity.HIGH,
                risk_score=12.0,
            ),
            DiffThreatSnapshot(
                threat_key="tk-reopened",
                title="Injection regression",
                layer=Layer.DESIGN_CODE,
                state=ThreatState.MITIGATED,
                verification=VerificationState.VERIFIED,
                confidence=0.9,
                risk_level=Severity.HIGH,
                risk_score=16.0,
            ),
        ],
    )

    b_in = ModelDiffInput(
        version_id=uuid.uuid4(),
        nodes=[
            _node_snap("component:auth", name="Auth Service", content_hash="h-auth-1"),
            _node_snap(
                "component:checkout",
                name="Checkout API v2",
                content_hash="h-chk-2",
                attrs={"framework": "fastapi", "version": "2"},
            ),
            _node_snap(
                "queue:settlement_bus",
                name="Settlement Kafka",
                node_type="queue",
                content_hash="h-q-1",
            ),
        ],
        edges=[
            DiffEdgeSnapshot(
                stable_key="data_flow:component:auth->component:checkout",
                edge_type="data_flow",
                src_stable_key="component:auth",
                dst_stable_key="component:checkout",
                attrs={"protocol": "HTTPS"},
                content_hash="e-2",
            )
        ],
        facts=[
            DiffFactSnapshot(
                subject_kind="node",
                subject_ref="component:auth",
                key="authn.required",
                value=True,
                status=FactStatus.CONFIRMED,
                confidence=1.0,
                source_type=SourceType.HUMAN,
            ),
            DiffFactSnapshot(
                subject_kind="node",
                subject_ref="component:checkout",
                key="rate_limit.present",
                value=True,
                status=FactStatus.CONFIRMED,
                confidence=1.0,
                source_type=SourceType.HUMAN,
            ),
            DiffFactSnapshot(
                subject_kind="node",
                subject_ref="queue:settlement_bus",
                key="transport.encrypted",
                value=True,
                status=FactStatus.PROPOSED,
                confidence=0.85,
                source_type=SourceType.DETERMINISTIC,
            ),
        ],
        threats=[
            DiffThreatSnapshot(
                threat_key="tk-unchanged",
                title="Token expiry check",
                layer=Layer.IDENTITY_ACCESS,
                state=ThreatState.ACCEPTED,
                verification=VerificationState.VERIFIED,
                confidence=0.9,
                risk_level=Severity.MEDIUM,
                risk_score=6.0,
            ),
            DiffThreatSnapshot(
                threat_key="tk-changed",
                title="Checkout BOLA",
                layer=Layer.APIS_INTEGRATIONS,
                state=ThreatState.ACCEPTED,
                verification=VerificationState.VERIFIED,
                confidence=0.95,
                risk_level=Severity.HIGH,
                risk_score=16.0,
            ),
            DiffThreatSnapshot(
                threat_key="tk-fixed",
                title="Rate limit gap",
                layer=Layer.OPERATIONS,
                state=ThreatState.MITIGATED,
                verification=VerificationState.VERIFIED,
                confidence=0.9,
                risk_level=Severity.MEDIUM,
                risk_score=4.0,
            ),
            DiffThreatSnapshot(
                threat_key="tk-reopened",
                title="Injection regression",
                layer=Layer.DESIGN_CODE,
                state=ThreatState.PROPOSED,
                verification=VerificationState.PLAUSIBLE,
                confidence=0.8,
                risk_level=Severity.HIGH,
                risk_score=16.0,
            ),
            DiffThreatSnapshot(
                threat_key="tk-new",
                title="Unencrypted broker topic",
                layer=Layer.DATA,
                state=ThreatState.PROPOSED,
                verification=VerificationState.NEEDS_INFO,
                confidence=0.7,
                risk_level=Severity.HIGH,
                risk_score=12.0,
            ),
        ],
    )

    diff = compute_model_diff(a_in, b_in)
    assert [n.stable_key for n in diff.added_nodes] == ["queue:settlement_bus"]
    assert [n.stable_key for n in diff.removed_nodes] == ["datastore:legacy_db"]
    assert [n.stable_key for n in diff.changed_nodes] == ["component:checkout"]
    assert diff.unchanged_node_keys == ("component:auth",)

    assert [(f.subject_ref, f.key) for f in diff.added_facts] == [
        ("queue:settlement_bus", "transport.encrypted")
    ]
    assert [(f.subject_ref, f.key) for f in diff.removed_facts] == [
        ("datastore:legacy_db", "data.encrypted_at_rest")
    ]
    assert [(f.subject_ref, f.key) for f in diff.changed_facts] == [
        ("component:checkout", "rate_limit.present")
    ]

    assert [t.threat_key for t in diff.new_threats] == ["tk-new"]
    assert [t.threat_key for t in diff.changed_threats] == ["tk-changed"]
    assert {t.threat_key for t in diff.resolved_threats} == {"tk-gone", "tk-fixed"}
    assert [t.threat_key for t in diff.reopened_threats] == ["tk-reopened"]
    assert diff.summary.threats_unchanged == 1
    assert diff.summary.nodes_unchanged == 1


def test_FR_M_7_incremental_scope_and_slicer_skip_unchanged_nodes() -> None:
    """FR-M-7: Unchanged nodes (same hash & same facts/edges) are excluded from LLM slices."""
    vid_a = uuid.uuid4()
    vid_b = uuid.uuid4()
    diff = compute_model_diff(
        ModelDiffInput(
            version_id=vid_a,
            nodes=[
                _node_snap("component:svc-a", name="Service A", content_hash="h-a"),
                _node_snap("component:svc-b", name="Service B", content_hash="h-b-1"),
                _node_snap("component:svc-c", name="Service C", content_hash="h-c"),
            ],
            edges=[],
            facts=[
                DiffFactSnapshot(
                    subject_kind="node",
                    subject_ref="component:svc-c",
                    key="authn.required",
                    value=True,
                    status=FactStatus.CONFIRMED,
                    confidence=1.0,
                    source_type=SourceType.DETERMINISTIC,
                )
            ],
            threats=[],
        ),
        ModelDiffInput(
            version_id=vid_b,
            nodes=[
                _node_snap("component:svc-a", name="Service A", content_hash="h-a"),
                _node_snap("component:svc-b", name="Service B", content_hash="h-b-2"),
                _node_snap("component:svc-c", name="Service C", content_hash="h-c"),
            ],
            edges=[],
            facts=[
                DiffFactSnapshot(
                    subject_kind="node",
                    subject_ref="component:svc-c",
                    key="authn.required",
                    value=False,
                    status=FactStatus.CONFIRMED,
                    confidence=1.0,
                    source_type=SourceType.DETERMINISTIC,
                )
            ],
            threats=[],
        ),
    )

    scope = compute_incremental_node_scope(diff)
    assert scope.dirty_node_keys == ("component:svc-b", "component:svc-c")
    assert scope.unchanged_node_keys == ("component:svc-a",)

    ev = EvidenceInput(kind="file", ref="app.py:1-5")
    domain_nodes = [
        Node(
            id=uuid.uuid4(),
            version_id=vid_b,
            stable_key="component:svc-a",
            type="component",
            name="Service A",
            content_hash="h-a",
            layer=Layer.DESIGN_CODE,
            evidence=[ev],
        ),
        Node(
            id=uuid.uuid4(),
            version_id=vid_b,
            stable_key="component:svc-b",
            type="component",
            name="Service B",
            content_hash="h-b-2",
            layer=Layer.DESIGN_CODE,
            evidence=[ev],
        ),
        Node(
            id=uuid.uuid4(),
            version_id=vid_b,
            stable_key="component:svc-c",
            type="component",
            name="Service C",
            content_hash="h-c",
            layer=Layer.DESIGN_CODE,
            evidence=[ev],
        ),
    ]
    fact_c = Fact(
        id=uuid.uuid4(),
        version_id=vid_b,
        subject_kind="node",
        subject_id=domain_nodes[2].id,
        key="authn.required",
        value=False,
        layer=Layer.IDENTITY_ACCESS,
        locked=True,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="test"),
            evidence=[ev],
            confidence=1.0,
            status=FactStatus.CONFIRMED,
            searched=["decorators"],
        ),
    )
    edges: list[Edge] = []
    slices = build_reasoning_slices(
        nodes=domain_nodes,
        edges=edges,
        facts=[fact_c],
        candidates=[],
        focus_node_keys=set(scope.dirty_node_keys),
    )
    assert [s.focus_stable_key for s in slices] == ["component:svc-b", "component:svc-c"]
