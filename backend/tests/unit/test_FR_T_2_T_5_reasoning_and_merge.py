"""Step 16 TDD unit tests: slicing, stub-LLM grounding rejection, abuse cases, canonical merge.

Requirements: FR-T-2, FR-T-3, FR-T-4, FR-T-5, FR-V-7.
"""

from __future__ import annotations

import json
import uuid

from tmp.core.common.config import AppSettings, LLMSettings, load_settings
from tmp.core.common.ids import uuid7
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.entities import Edge, Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import FactStatus, Layer, Severity, SourceType
from tmp.core.model.provenance import EvidenceInput
from tmp.engine.candidates import RuleTagRef, ThreatCandidate, canonical_threat_key_for
from tmp.engine.merge import merge_threat_candidates
from tmp.engine.reasoning import run_abuse_case_reasoning, run_contextual_reasoning
from tmp.engine.slicer import build_reasoning_slices


class _StubProvider:
    def __init__(self, payloads_by_prompt: dict[str, str]) -> None:
        self._payloads = payloads_by_prompt
        self.calls: list[str] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request.prompt_id)
        content = self._payloads[request.prompt_id]
        return ProviderResponse(content=content, tokens_in=120, tokens_out=80, cost_usd=0.002)


def _offline_settings() -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                vision_confidence_cap=0.5,
                providers=[
                    {"name": "primary", "kind": "openai_compatible", "redaction_required": True}
                ],
                job_classes={},
            )
        }
    )


def _sample_graph() -> tuple[
    list[Node], list[Edge], list[Fact], dict[tuple[str, uuid.UUID], list[EvidenceInput]]
]:
    ver_id = uuid7()
    tb_app = Node(
        id=uuid7(),
        version_id=ver_id,
        stable_key="trust_boundary:app-zone",
        type="trust_boundary",
        name="Application Zone",
        layer=Layer.DEPLOYMENT_ENV,
        content_hash="tb1",
        evidence=[
            EvidenceInput(kind="file", ref="deploy/k8s.yaml", excerpt_redacted="kind: Deployment")
        ],
    )
    comp = Node(
        id=uuid7(),
        version_id=ver_id,
        stable_key="component:checkout-service",
        type="component",
        name="checkout-service",
        parent_node_id=tb_app.id,
        layer=Layer.DESIGN_CODE,
        content_hash="c1",
        evidence=[
            EvidenceInput(
                kind="file",
                ref="app/checkout.py",
                range={"start_line": 10, "end_line": 25},
                excerpt_redacted="def apply_coupon(order, coupon): order.total -= coupon.amount",
            )
        ],
    )
    ep = Node(
        id=uuid7(),
        version_id=ver_id,
        stable_key="app.http_endpoint:POST /checkout/apply",
        type="app.http_endpoint",
        name="POST /checkout/apply",
        parent_node_id=comp.id,
        layer=Layer.APIS_INTEGRATIONS,
        content_hash="ep1",
        evidence=[
            EvidenceInput(
                kind="file",
                ref="app/routes.py",
                range={"start_line": 5, "end_line": 15},
                excerpt_redacted="@app.post('/checkout/apply')\ndef apply(): pass",
            )
        ],
    )
    edge = Edge(
        id=uuid7(),
        version_id=ver_id,
        stable_key="calls:component:checkout-service->app.http_endpoint:POST /checkout/apply",
        type="calls",
        src_node_id=comp.id,
        dst_node_id=ep.id,
        content_hash="e1",
        evidence=[EvidenceInput(kind="file", ref="app/routes.py")],
    )
    fact_ok = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=ep.id,
        key="deploy.exposure",
        value="internet",
        layer=Layer.DEPLOYMENT_ENV,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="fastapi"),
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app/routes.py",
                    range={"start_line": 1, "end_line": 15},
                    excerpt_redacted="uvicorn.run(app, host='0.0.0.0')",
                )
            ],
            confidence=0.90,
            status=FactStatus.CONFIRMED,
        ),
    )
    ev_map = {
        ("node", comp.id): comp.evidence,
        ("node", ep.id): ep.evidence,
        ("fact", fact_ok.id): fact_ok.provenance.evidence,
    }
    return [tb_app, comp, ep], [edge], [fact_ok], ev_map


def test_FR_T_2_rejects_ungrounded_llm_threats_and_accepts_cited_threats() -> None:
    """FR-T-2: Stub LLM threats without fact or evidence references or valid target are rejected."""
    nodes, edges, facts, ev_map = _sample_graph()
    fact_id = str(facts[0].id)
    slices = build_reasoning_slices(
        nodes=nodes,
        edges=edges,
        facts=facts,
        candidates=[],
        evidence_by_owner=ev_map,
        max_excerpts=3,
    )
    assert slices
    assert all(len(s.data_blocks) <= 3 for s in slices)

    stub_payload = json.dumps(
        {
            "candidate_decisions": [],
            "new_threats": [
                {
                    "title": "Grounded race condition in coupon checkout",
                    "scenario": (
                        "Parallel POST requests redeem single-use promo code simultaneously."
                    ),
                    "weakness_class": "race_condition",
                    "attack_vector": "concurrent_requests",
                    "target_ref": "app.http_endpoint:POST /checkout/apply",
                    "layer": "design_code",
                    "tags": [{"scheme": "CWE", "code": "362"}],
                    "fact_ids": [fact_id],
                    "evidence_ids": ["E1"],
                    "confidence": 0.95,
                },
                {
                    "title": "Ungrounded threat with empty fact_ids and evidence_ids",
                    "scenario": "Speculative memory leak issue.",
                    "weakness_class": "resource_leak",
                    "attack_vector": "generic_exhaustion",
                    "target_ref": "app.http_endpoint:POST /checkout/apply",
                    "layer": "operations",
                    "tags": [{"scheme": "STRIDE", "code": "D"}],
                    "fact_ids": [],
                    "evidence_ids": [],
                    "confidence": 0.7,
                },
                {
                    "title": "Threat pointing to non-existent target",
                    "scenario": "Mentions hallucinated node.",
                    "weakness_class": "hallucinated_bug",
                    "attack_vector": "unknown_path",
                    "target_ref": "component:does_not_exist",
                    "layer": "design_code",
                    "tags": [{"scheme": "STRIDE", "code": "T"}],
                    "fact_ids": [fact_id],
                    "evidence_ids": [],
                    "confidence": 0.7,
                },
            ],
        }
    )

    gateway = LLMGateway(
        settings=_offline_settings(),
        provider=_StubProvider({"P-THREAT-CONTEXT": stub_payload}),
    )
    res = run_contextual_reasoning(
        gateway=gateway,
        slices=slices[:1],
        nodes=nodes,
        edges=edges,
        facts=facts,
        methodology="stride",
        taxonomies=["STRIDE", "CWE"],
    )
    assert len(res.candidates) == 1
    assert res.rejected_count == 2
    accepted = res.candidates[0]
    assert accepted.title == "Grounded race condition in coupon checkout"
    assert accepted.confidence <= 0.8  # capped by LLM gateway
    assert accepted.evidence


def test_FR_T_3_abuse_case_reasoning_requires_invariant_and_grounding() -> None:
    """FR-T-3: Abuse-case pass integrates business rules and filters ungrounded outputs."""
    nodes, edges, facts, ev_map = _sample_graph()
    slices = build_reasoning_slices(
        nodes=nodes,
        edges=edges,
        facts=facts,
        candidates=[],
        evidence_by_owner=ev_map,
    )
    abuse_payload = json.dumps(
        {
            "abuse_cases": [
                {
                    "rule_id": "BR-1",
                    "title": "Negative order total via stacked coupons",
                    "scenario_steps": [
                        "Apply discount code A",
                        "Apply discount code B in same checkout call",
                    ],
                    "violated_invariant": "Order total must never fall below zero",
                    "target_ref": "app.http_endpoint:POST /checkout/apply",
                    "fact_ids": [str(facts[0].id)],
                    "evidence_ids": ["E1"],
                    "needs_verification": True,
                    "confidence": 0.75,
                },
                {
                    "rule_id": "BR-2",
                    "title": "Ungrounded abuse case missing citations",
                    "scenario_steps": ["Send payload"],
                    "violated_invariant": "Some invariant",
                    "target_ref": "app.http_endpoint:POST /checkout/apply",
                    "fact_ids": [],
                    "evidence_ids": [],
                    "needs_verification": True,
                    "confidence": 0.6,
                },
            ]
        }
    )
    gateway = LLMGateway(
        settings=_offline_settings(),
        provider=_StubProvider({"P-ABUSE-CASE": abuse_payload}),
    )
    res = run_abuse_case_reasoning(
        gateway=gateway,
        business_rules=["Order total must never fall below zero"],
        slices=slices[:1],
        nodes=nodes,
        edges=edges,
        facts=facts,
    )
    assert len(res.candidates) == 1
    assert res.rejected_count == 1
    assert res.candidates[0].needs_info is True
    assert "Order total must never fall below zero" in res.candidates[0].scenario


def test_FR_T_4_T_5_duplicate_candidates_merge_with_unioned_tags_and_taxonomy_selection() -> None:
    """FR-T-4, FR-T-5: Duplicate canonical keys merge with unioned tags and selected taxonomies."""
    nid = uuid7()
    f1 = uuid7()
    f2 = uuid7()
    tkey = canonical_threat_key_for(
        target_stable_key="app.http_endpoint:GET /orders/{id}",
        weakness_class="broken_object_level_authorization",
        attack_vector="parameter_tampering",
    )

    cand_rule = ThreatCandidate(
        canonical_threat_key=tkey,
        rule_id="API-BOLA-001",
        rule_version=1,
        pack="owasp_api",
        title="Object-level authorization may be missing",
        scenario="Caller swaps object id in GET /orders/{id}.",
        layer=Layer.IDENTITY_ACCESS,
        weakness_class="broken_object_level_authorization",
        attack_vector="parameter_tampering",
        severity_hint=Severity.HIGH,
        target_kind="node",
        target_id=nid,
        target_stable_key="app.http_endpoint:GET /orders/{id}",
        target_name="GET /orders/{id}",
        target_links=[("node", nid)],
        supporting_fact_ids=[f1],
        evidence=[EvidenceInput(kind="file", ref="app/orders.py")],
        confidence=0.90,
        needs_info=False,
        tags=[RuleTagRef(scheme="OWASP-API", code="API1"), RuleTagRef(scheme="CWE", code="639")],
        mitigation_refs=["MIT-AUTHZ-OBJ"],
    )
    cand_llm = ThreatCandidate(
        canonical_threat_key=tkey,
        rule_id="P-THREAT-CONTEXT",
        rule_version=1,
        pack="llm_reasoning",
        title="Cross-tenant order readout via IDOR",
        scenario="Detailed LLM scenario naming order_id swap across accounts.",
        layer=Layer.IDENTITY_ACCESS,
        weakness_class="broken_object_level_authorization",
        attack_vector="parameter_tampering",
        severity_hint=Severity.CRITICAL,
        target_kind="node",
        target_id=nid,
        target_stable_key="app.http_endpoint:GET /orders/{id}",
        target_name="GET /orders/{id}",
        target_links=[("node", nid)],
        supporting_fact_ids=[f2],
        evidence=[EvidenceInput(kind="file", ref="app/authz.py")],
        confidence=0.72,
        needs_info=False,
        tags=[RuleTagRef(scheme="STRIDE", code="I"), RuleTagRef(scheme="CWE", code="639")],
        mitigation_refs=["ASVS-4.2.1"],
    )

    merged = merge_threat_candidates(
        [cand_rule, cand_llm],
        selected_taxonomies=["OWASP-API", "STRIDE", "CWE"],
    )
    assert len(merged) == 1
    m = merged[0]
    tag_set = set(m.tags)
    assert tag_set == {("OWASP-API", "API1"), ("CWE", "639"), ("STRIDE", "I")}
    assert m.severity_hint == Severity.CRITICAL
    assert m.confidence == 0.72  # propagated by minimum
    assert set(m.contributing_rule_ids) == {"API-BOLA-001", "P-THREAT-CONTEXT"}
    assert len(m.evidence) == 2
    assert set(m.mitigation_refs) == {"MIT-AUTHZ-OBJ", "ASVS-4.2.1"}

    # Filtered taxonomy selection preserves single register item while keeping selected schemes
    merged_filtered = merge_threat_candidates(
        [cand_rule, cand_llm],
        selected_taxonomies=["STRIDE"],
    )
    assert len(merged_filtered) == 1
    assert ("STRIDE", "I") in merged_filtered[0].tags


def test_FR_T_2_edge_target_and_validation_fallback_edges() -> None:
    """FR-T-2, FR-T-3: Support edge target_ref, reject forged UUIDs, and survive schema fail."""
    nodes, edges, facts, ev_map = _sample_graph()
    slices = build_reasoning_slices(
        nodes=nodes,
        edges=edges,
        facts=facts,
        candidates=[],
        evidence_by_owner=ev_map,
    )
    edge_key = edges[0].stable_key
    edge_payload = json.dumps(
        {
            "candidate_decisions": [],
            "new_threats": [
                {
                    "title": "Unencrypted inter-service flow",
                    "scenario": "Service traffic lacks mutual TLS verification.",
                    "weakness_class": "cleartext_transmission",
                    "attack_vector": "sniffing",
                    "target_ref": edge_key,
                    "layer": "data",
                    "tags": [{"scheme": "STRIDE", "code": "I"}],
                    "fact_ids": ["not-a-uuid", str(facts[0].id)],
                    "evidence_ids": ["E1"],
                    "confidence": 0.7,
                }
            ],
        }
    )
    gw_edge = LLMGateway(
        settings=_offline_settings(),
        provider=_StubProvider({"P-THREAT-CONTEXT": edge_payload}),
    )
    edge_res = run_contextual_reasoning(
        gateway=gw_edge,
        slices=slices[:1],
        nodes=nodes,
        edges=edges,
        facts=facts,
        evidence_by_owner=ev_map,
    )
    assert len(edge_res.candidates) == 1
    assert edge_res.candidates[0].target_kind == "edge"

    edge_abuse_payload = json.dumps(
        {
            "abuse_cases": [
                {
                    "rule_id": "BR-EDGE",
                    "title": "Unencrypted inter-service call abused",
                    "scenario_steps": ["Intercept cleartext payload"],
                    "violated_invariant": "Sensitive inter-service hops must encrypt",
                    "target_ref": edge_key,
                    "fact_ids": [],
                    "evidence_ids": ["E1"],
                    "needs_verification": True,
                    "confidence": 0.65,
                },
                {
                    "rule_id": "BR-BAD-TARGET",
                    "title": "Bad target",
                    "scenario_steps": ["Step 1"],
                    "violated_invariant": "Invariant X",
                    "target_ref": "component:nonexistent",
                    "fact_ids": [str(facts[0].id)],
                    "evidence_ids": [],
                    "needs_verification": True,
                    "confidence": 0.6,
                },
            ]
        }
    )
    gw_abuse_edge = LLMGateway(
        settings=_offline_settings(),
        provider=_StubProvider({"P-ABUSE-CASE": edge_abuse_payload}),
    )
    abuse_edge_res = run_abuse_case_reasoning(
        gateway=gw_abuse_edge,
        business_rules=["Sensitive inter-service hops must encrypt"],
        slices=slices[:1],
        nodes=nodes,
        edges=edges,
        facts=facts,
        evidence_by_owner=ev_map,
    )
    assert len(abuse_edge_res.candidates) == 1
    assert abuse_edge_res.candidates[0].target_kind == "edge"
    assert abuse_edge_res.rejected_count == 1

    gw_invalid = LLMGateway(
        settings=_offline_settings(),
        provider=_StubProvider({"P-THREAT-CONTEXT": "not json", "P-ABUSE-CASE": "not json"}),
    )
    ctx_fail = run_contextual_reasoning(
        gateway=gw_invalid,
        slices=slices[:1],
        nodes=nodes,
        edges=edges,
        facts=facts,
    )
    abuse_fail = run_abuse_case_reasoning(
        gateway=gw_invalid,
        business_rules=["No negative balances"],
        slices=slices[:1],
        nodes=nodes,
        edges=edges,
        facts=facts,
    )
    assert ctx_fail.candidates == []
    assert abuse_fail.candidates == []
    assert (
        run_contextual_reasoning(
            gateway=gw_invalid, slices=[], nodes=nodes, edges=edges, facts=facts
        ).calls_made
        == 0
    )
    assert (
        run_abuse_case_reasoning(
            gateway=gw_invalid,
            business_rules=[],
            slices=slices,
            nodes=nodes,
            edges=edges,
            facts=facts,
        ).calls_made
        == 0
    )
