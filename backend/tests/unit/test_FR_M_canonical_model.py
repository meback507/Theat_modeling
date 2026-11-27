"""Step 4 unit and property tests: stable keys, content hashes, provenance, validator, completeness.

Requirements: FR-M-1, FR-M-2, FR-M-3, FR-M-5, FR-P-5.
"""

from __future__ import annotations

import uuid

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tmp.core.common.exceptions import ValidationError
from tmp.core.common.ids import uuid7
from tmp.core.model.completeness import calculate_completeness
from tmp.core.model.entities import Edge, Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import FactStatus, Layer, NodeType, SourceType
from tmp.core.model.hashing import (
    compute_edge_content_hash,
    compute_node_content_hash,
    is_unknown_value,
)
from tmp.core.model.keys import make_edge_stable_key, make_node_stable_key
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.validator import assert_model_consistent, validate_model_consistency

_NON_EMPTY_TEXT = st.text(
    alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd"), whitelist_characters="/_-{} "),
    min_size=1,
    max_size=40,
).filter(lambda s: bool(s.strip()))

_JSON_VALUE = st.one_of(
    st.booleans(),
    st.integers(min_value=-1000, max_value=1000),
    st.text(min_size=0, max_size=20),
)


@given(node_type=_NON_EMPTY_TEXT, identity=_NON_EMPTY_TEXT)
def test_FR_M_1_stable_key_property_idempotent_and_well_formed(
    node_type: str,
    identity: str,
) -> None:
    """FR-M-1: Stable keys are deterministic, normalized, and idempotent."""
    key1 = make_node_stable_key(node_type, identity)
    nt_part, id_part = key1.split(":", 1)
    key2 = make_node_stable_key(nt_part, id_part)
    assert key1 == key2
    assert nt_part == nt_part.lower().strip()
    assert "  " not in id_part

    edge_key = make_edge_stable_key("data_flow", key1, "datastore:orders-db")
    assert edge_key == f"data_flow:{key1}->datastore:orders-db"


@given(
    name=_NON_EMPTY_TEXT,
    node_type=_NON_EMPTY_TEXT,
    keys=st.lists(st.text(min_size=1, max_size=10), min_size=1, max_size=5, unique=True),
    vals=st.lists(_JSON_VALUE, min_size=5, max_size=5),
)
def test_FR_M_3_content_hash_property_order_invariant_and_sensitive(
    name: str,
    node_type: str,
    keys: list[str],
    vals: list[bool | int | str],
) -> None:
    """FR-M-3: Content hashes are order-invariant over attrs and reflect mutations."""
    attrs_forward = dict(zip(keys, vals, strict=False))
    attrs_reverse = dict(reversed(list(attrs_forward.items())))

    h1 = compute_node_content_hash(
        stable_key=make_node_stable_key(node_type, name),
        node_type=node_type,
        name=name,
        parent_stable_key=None,
        layer=Layer.DESIGN_CODE,
        attrs=attrs_forward,
    )
    h2 = compute_node_content_hash(
        stable_key=make_node_stable_key(node_type, name),
        node_type=node_type,
        name=name,
        parent_stable_key=None,
        layer=Layer.DESIGN_CODE,
        attrs=attrs_reverse,
    )
    assert h1 == h2
    assert len(h1) == 64

    h_changed = compute_node_content_hash(
        stable_key=make_node_stable_key(node_type, name),
        node_type=node_type,
        name=f"{name}-v2",
        parent_stable_key=None,
        layer=Layer.DESIGN_CODE,
        attrs=attrs_forward,
    )
    assert h_changed != h1

    eh1 = compute_edge_content_hash(
        stable_key="data_flow:a->b",
        edge_type="data_flow",
        src_stable_key="a",
        dst_stable_key="b",
        attrs=attrs_forward,
    )
    eh2 = compute_edge_content_hash(
        stable_key="data_flow:a->b",
        edge_type="data_flow",
        src_stable_key="a",
        dst_stable_key="b",
        attrs=attrs_reverse,
    )
    assert eh1 == eh2


def test_FR_M_1_FR_M_2_unknown_values_and_provenance_envelope_round_trip() -> None:
    """FR-M-1, FR-M-2: Unknown facts and provenance envelopes serialize round-trip cleanly."""
    vid = uuid7()
    nid = uuid7()
    env = ProvenanceEnvelope(
        source=ProvenanceSource(
            type=SourceType.DETERMINISTIC, extractor="fastapi", extractor_version="1"
        ),
        evidence=[],
        confidence=0.2,
        status=FactStatus.UNKNOWN,
        searched=["middleware", "route_decorators"],
        first_seen_version=vid,
        last_seen_version=vid,
    )
    fact = Fact(
        id=uuid7(),
        version_id=vid,
        subject_kind="node",
        subject_id=nid,
        key="authz.object_level_check",
        value={"unknown": True},
        layer=Layer.IDENTITY_ACCESS,
        locked=False,
        provenance=env,
    )
    raw = fact.model_dump_json()
    restored = Fact.model_validate_json(raw)
    assert restored == fact
    assert is_unknown_value(restored.value) is True
    assert restored.provenance.searched == ["middleware", "route_decorators"]


def _ev() -> list[EvidenceInput]:
    return [EvidenceInput(kind="file", ref="app/main.py", range={"start_line": 1, "end_line": 10})]


def test_FR_M_5_consistency_validator_rules() -> None:
    """FR-M-5: Validator catches orphan edges, missing authn on entry points,
    datastores outside trust zones, and orphan nodes.
    """
    vid = uuid7()
    tb_id = uuid7()
    ep_id = uuid7()
    svc_id = uuid7()
    db_id = uuid7()

    tb = Node(
        id=tb_id,
        version_id=vid,
        stable_key="trust_boundary:app-zone",
        type=NodeType.TRUST_BOUNDARY.value,
        name="app-zone",
        content_hash="h-tb",
        evidence=_ev(),
    )
    ep = Node(
        id=ep_id,
        version_id=vid,
        stable_key="app.http_endpoint:GET /accounts/{id}",
        type="app.http_endpoint",
        name="GET /accounts/{id}",
        parent_node_id=tb_id,
        content_hash="h-ep",
        layer=Layer.APIS_INTEGRATIONS,
        evidence=_ev(),
    )
    svc = Node(
        id=svc_id,
        version_id=vid,
        stable_key="component:svc-accounts",
        type=NodeType.COMPONENT.value,
        name="svc-accounts",
        parent_node_id=tb_id,
        content_hash="h-svc",
        layer=Layer.DESIGN_CODE,
        evidence=_ev(),
    )
    db = Node(
        id=db_id,
        version_id=vid,
        stable_key="datastore:accounts-db",
        type=NodeType.DATASTORE.value,
        name="accounts-db",
        parent_node_id=tb_id,
        content_hash="h-db",
        layer=Layer.DATA,
        evidence=_ev(),
    )
    e1 = Edge(
        id=uuid7(),
        version_id=vid,
        stable_key="call:ep->svc",
        type="call",
        src_node_id=ep_id,
        dst_node_id=svc_id,
        content_hash="he1",
        evidence=_ev(),
    )
    e2 = Edge(
        id=uuid7(),
        version_id=vid,
        stable_key="data_flow:svc->db",
        type="data_flow",
        src_node_id=svc_id,
        dst_node_id=db_id,
        content_hash="he2",
        evidence=_ev(),
    )
    authn_unknown = Fact(
        id=uuid7(),
        version_id=vid,
        subject_kind="node",
        subject_id=ep_id,
        key="authn.required",
        value={"unknown": True},
        layer=Layer.IDENTITY_ACCESS,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC),
            evidence=[],
            confidence=0.2,
            status=FactStatus.UNKNOWN,
            searched=["decorators"],
        ),
    )

    # Valid graph (unknown authn fact is explicitly allowed by FR-M-5)
    report = validate_model_consistency(
        nodes=[tb, ep, svc, db],
        edges=[e1, e2],
        facts=[authn_unknown],
    )
    assert report.valid is True
    assert report.violations == []

    # 1. Entry point without authentication fact -> rejected
    missing_auth = validate_model_consistency(nodes=[tb, ep, svc, db], edges=[e1, e2], facts=[])
    assert missing_auth.valid is False
    assert any(v.code == "entry_point_missing_authn" for v in missing_auth.violations)
    with pytest.raises(ValidationError):
        assert_model_consistent(nodes=[tb, ep, svc, db], edges=[e1, e2], facts=[])

    # 2. Orphan edge -> rejected
    orphan_edge = Edge(
        id=uuid7(),
        version_id=vid,
        stable_key="data_flow:svc->missing",
        type="data_flow",
        src_node_id=svc_id,
        dst_node_id=uuid.uuid4(),
        content_hash="he-bad",
        evidence=_ev(),
    )
    edge_rep = validate_model_consistency(
        nodes=[tb, ep, svc, db],
        edges=[e1, e2, orphan_edge],
        facts=[authn_unknown],
    )
    assert any(v.code == "orphan_edge" for v in edge_rep.violations)

    # 3. Datastore outside trust boundary -> rejected
    unbounded_db = db.model_copy(update={"parent_node_id": None})
    db_rep = validate_model_consistency(
        nodes=[tb, ep, svc, unbounded_db],
        edges=[e1, e2],
        facts=[authn_unknown],
    )
    assert any(v.code == "datastore_missing_trust_zone" for v in db_rep.violations)

    # 4. Orphan node -> rejected
    lonely = Node(
        id=uuid7(),
        version_id=vid,
        stable_key="component:lonely",
        type=NodeType.COMPONENT.value,
        name="lonely",
        content_hash="h-lonely",
        evidence=_ev(),
    )
    orphan_rep = validate_model_consistency(
        nodes=[tb, ep, svc, db, lonely],
        edges=[e1, e2],
        facts=[authn_unknown],
    )
    assert any(v.code == "orphan_node" for v in orphan_rep.violations)


def test_FR_P_5_completeness_uses_evidence_never_confidence() -> None:
    """FR-P-5: Completeness score per layer reflects evidence received, never LLM confidence."""
    vid = uuid7()
    nid = uuid7()

    empty = calculate_completeness(facts=[], evidence=[])
    assert empty.assessed_layers == 0
    assert empty.total_evidence == 0
    assert all(entry.status == "not_assessed" for entry in empty.layers.values())
    assert all(entry.score == 0.0 for entry in empty.layers.values())

    f1_id = uuid7()
    ev1 = EvidenceInput(kind="file", ref="app/auth.py", range={"start_line": 1, "end_line": 5})
    low_llm_fact = Fact(
        id=f1_id,
        version_id=vid,
        subject_kind="node",
        subject_id=nid,
        key="authn.required",
        value=True,
        layer=Layer.IDENTITY_ACCESS,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.LLM),
            evidence=[ev1],
            confidence=0.15,
            status=FactStatus.PROPOSED,
        ),
    )
    high_det_fact = low_llm_fact.model_copy(
        update={
            "provenance": ProvenanceEnvelope(
                source=ProvenanceSource(type=SourceType.DETERMINISTIC),
                evidence=[ev1],
                confidence=0.99,
                status=FactStatus.CONFIRMED,
            )
        }
    )

    comp_low = calculate_completeness(facts=[low_llm_fact], evidence=[(f1_id, ev1)])
    comp_high = calculate_completeness(facts=[high_det_fact], evidence=[(f1_id, ev1)])
    assert comp_low.layers[Layer.IDENTITY_ACCESS] == comp_high.layers[Layer.IDENTITY_ACCESS]
    assert comp_low.layers[Layer.IDENTITY_ACCESS].assessed is True
    assert comp_low.layers[Layer.IDENTITY_ACCESS].evidence_count == 1
    assert comp_low.layers[Layer.OPERATIONS].status == "not_assessed"

    custom = calculate_completeness(
        facts=[low_llm_fact],
        evidence=[(f1_id, ev1), (uuid7(), ev1)],
        target_per_layer={Layer.IDENTITY_ACCESS: 1},
    )
    assert custom.layers[Layer.IDENTITY_ACCESS].status == "assessed"
    assert custom.layers[Layer.IDENTITY_ACCESS].score == 1.0
    as_json = custom.to_json_dict()
    assert as_json["assessed_layers"] == 1


def test_FR_M_edge_cases_keys_hashing_provenance_and_contains_cycles() -> None:
    """FR-M-1, FR-M-2, FR-M-3, FR-M-5: Validate rejection paths and JSON/CONTAINS edge cases."""
    from tmp.core.common.exceptions import ProvenanceValidationError
    from tmp.core.model.enums import ConfidenceBand, EdgeType
    from tmp.core.model.hashing import canonical_json
    from tmp.core.model.keys import normalize_edge_type, normalize_node_type

    with pytest.raises(ValidationError):
        normalize_node_type("   ")
    with pytest.raises(ValidationError):
        normalize_node_type("bad:type")
    with pytest.raises(ValidationError):
        normalize_edge_type("   ")
    with pytest.raises(ValidationError):
        normalize_edge_type("bad:edge")
    with pytest.raises(ValidationError):
        make_node_stable_key("component", "   ")
    with pytest.raises(ValidationError):
        make_edge_stable_key("call", "", "component:b")

    assert is_unknown_value(None) is True
    assert is_unknown_value("unknown") is True
    assert is_unknown_value(False) is False

    ev = EvidenceInput(kind="file", ref="app/x.py")
    serialized = canonical_json({"id": uuid7(), "layer": Layer.DATA, "ev": ev})
    assert "data" in serialized
    with pytest.raises(TypeError):
        canonical_json({"bad": object()})

    with pytest.raises(ProvenanceValidationError):
        ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC),
            evidence=[],
            confidence=0.2,
            status=FactStatus.UNKNOWN,
            searched=None,
        )
    with pytest.raises(ProvenanceValidationError):
        ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC),
            evidence=[],
            confidence=0.9,
            status=FactStatus.CONFIRMED,
        )

    env_high = ProvenanceEnvelope(
        source=ProvenanceSource(type=SourceType.HUMAN),
        evidence=[ev],
        confidence=0.95,
        status=FactStatus.CONFIRMED,
    )
    assert env_high.band == ConfidenceBand.HIGH

    # CONTAINS-based trust zone placement plus cyclic parent_node_id should terminate cleanly
    vid = uuid7()
    tb_id = uuid7()
    svc_id = uuid7()
    db_id = uuid7()
    tb = Node(
        id=tb_id,
        version_id=vid,
        stable_key="trust_boundary:zone-a",
        type=NodeType.TRUST_BOUNDARY.value,
        name="zone-a",
        content_hash="h-tb",
    )
    svc = Node(
        id=svc_id,
        version_id=vid,
        stable_key="component:svc-a",
        type=NodeType.COMPONENT.value,
        name="svc-a",
        parent_node_id=tb_id,
        content_hash="h-svc",
    )
    db_cyclic = Node(
        id=db_id,
        version_id=vid,
        stable_key="datastore:db-a",
        type=NodeType.DATASTORE.value,
        name="db-a",
        parent_node_id=db_id,
        content_hash="h-db",
    )
    contains_edge = Edge(
        id=uuid7(),
        version_id=vid,
        stable_key="contains:zone-a->db-a",
        type=EdgeType.CONTAINS.value,
        src_node_id=tb_id,
        dst_node_id=db_id,
        content_hash="hc",
    )
    flow_edge = Edge(
        id=uuid7(),
        version_id=vid,
        stable_key="data_flow:svc-a->db-a",
        type=EdgeType.DATA_FLOW.value,
        src_node_id=svc_id,
        dst_node_id=db_id,
        content_hash="hf",
    )
    non_authn_fact = Fact(
        id=uuid7(),
        version_id=vid,
        subject_kind="node",
        subject_id=svc_id,
        key="data.classification",
        value="pii",
        layer=Layer.DATA,
        provenance=env_high,
    )
    rep = validate_model_consistency(
        nodes=[tb, svc, db_cyclic],
        edges=[contains_edge, flow_edge],
        facts=[non_authn_fact],
    )
    assert rep.valid is True
