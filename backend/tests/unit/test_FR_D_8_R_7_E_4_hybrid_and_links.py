"""Unit tests for Step 44: Hybrid design-vs-code reconciliation & linked estate inheritance.

Requirements: FR-D-8, FR-R-7, FR-E-4.
"""

from __future__ import annotations

import uuid

from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.core.model.provenance import EvidenceInput
from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER
from tmp.estate.links import resolve_estate_link_inheritance
from tmp.estate.paths import EstateGraphNode, RankedAttackPath
from tmp.verification.hybrid import (
    HybridEdgeInput,
    HybridFactInput,
    HybridNodeInput,
    reconcile_hybrid_design_vs_code,
)


def _ev(kind: str, ref: str) -> EvidenceInput:
    return EvidenceInput(kind=kind, ref=ref, range={"start_line": 1, "end_line": 1})


def test_FR_D_8_R_7_hybrid_reconciliation_detects_all_drift_classes() -> None:
    """Detect undocumented code endpoints, unimplemented design assets, fact & flow drifts."""
    # Matched node in both code + design (normalized name/key) -> but auth fact drifts!
    code_ep = HybridNodeInput(
        id=uuid.uuid4(),
        stable_key="entry_point:get:/api/orders",
        node_type="entry_point",
        name="GET /api/orders",
        layer=Layer.DESIGN_CODE,
        evidence_kinds=("file",),
        attrs={"origin": "code"},
    )
    design_ep = HybridNodeInput(
        id=uuid.uuid4(),
        stable_key="component:get_api_orders",
        node_type="component",
        name="GET /api/orders",
        layer=Layer.DESIGN_CODE,
        evidence_kinds=("diagram",),
        attrs={"origin": "design"},
    )
    # Code-only undocumented admin endpoint
    undoc_code = HybridNodeInput(
        id=uuid.uuid4(),
        stable_key="entry_point:post:/api/admin/export",
        node_type="entry_point",
        name="POST /api/admin/export",
        layer=Layer.DESIGN_CODE,
        evidence_kinds=("file",),
    )
    # Design-only unimplemented vault datastore
    unimpl_design = HybridNodeInput(
        id=uuid.uuid4(),
        stable_key="datastore:audit_vault",
        node_type="datastore",
        name="Audit Vault",
        layer=Layer.DATA,
        evidence_kinds=("document",),
    )

    edges = [
        HybridEdgeInput(
            id=uuid.uuid4(),
            stable_key="dataflow:code_only",
            edge_type="dataflow",
            src_key=code_ep.stable_key,
            dst_key=undoc_code.stable_key,
            evidence_kinds=("file",),
        ),
    ]
    facts = [
        HybridFactInput(
            id=uuid.uuid4(),
            subject_key=design_ep.stable_key,
            subject_name=design_ep.name,
            key="authn.required",
            value=True,
            status=FactStatus.PROPOSED,
            source_type=SourceType.DETERMINISTIC,
            evidence_kinds=("diagram",),
        ),
        HybridFactInput(
            id=uuid.uuid4(),
            subject_key=code_ep.stable_key,
            subject_name=code_ep.name,
            key="authn.required",
            value=False,
            status=FactStatus.PROPOSED,
            source_type=SourceType.DETERMINISTIC,
            evidence_kinds=("file",),
        ),
    ]

    report = reconcile_hybrid_design_vs_code(
        nodes=[code_ep, design_ep, undoc_code, unimpl_design],
        edges=edges,
        facts=facts,
    )
    assert report.drift_count >= 4
    cats = {f.category for f in report.findings}
    assert "undocumented_code_entry_point" in cats
    assert "unimplemented_design_component" in cats
    assert "fact_value_drift" in cats
    assert "unmatched_flow_drift" in cats

    auth_drift = next(f for f in report.findings if f.category == "fact_value_drift")
    assert auth_drift.fact_key == "authn.required"
    assert auth_drift.severity == "high"
    assert auth_drift.design_value == "true"
    assert auth_drift.code_value == "false"

    # Matching code + design with aligned facts yields zero drift
    aligned_report = reconcile_hybrid_design_vs_code(
        nodes=[code_ep, design_ep],
        edges=[],
        facts=[
            facts[0],
            HybridFactInput(
                id=uuid.uuid4(),
                subject_key=code_ep.stable_key,
                subject_name=code_ep.name,
                key="authn.required",
                value=True,
                status=FactStatus.CONFIRMED,
                source_type=SourceType.DETERMINISTIC,
                evidence_kinds=("file",),
            ),
        ],
    )
    assert aligned_report.drift_count == 0


def test_FR_E_4_linked_estate_reference_inherits_attack_paths_read_only() -> None:
    """Application linked by reference inherits matching estate attack paths & exposure gaps."""
    portal = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="application_asset:portal-web",
        node_type="application_asset",
        name="Customer Portal",
        layer=Layer.DEPLOYMENT_ENV,
        attrs={"exposure": "internet", "opaque": True},
        evidence=(_ev("file", "cmdb.csv"),),
    )
    unrelated = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="server:print-spooler",
        node_type="server",
        name="Print Spooler",
        layer=Layer.DEPLOYMENT_ENV,
        attrs={},
        evidence=(_ev("file", "cmdb.csv"),),
    )
    p1 = RankedAttackPath(
        rank=1,
        path_id="path-portal-db",
        score=86.0,
        severity="critical",
        hop_count=2,
        privilege_gain=20.0,
        crown_jewel_bonus=40.0,
        verified_controls_count=0,
        unknown_controls_count=1,
        entry_key="firewall:inet",
        target_key="server:core-db",
        target_name="Core DB",
        path_keys=["firewall:inet", "application_asset:portal-web", "server:core-db"],
        attack_techniques=["T1190 Exploit Public-Facing Application"],
        hops=[],
        summary="Internet GW -> Customer Portal -> Core DB",
    )
    p_other = RankedAttackPath(
        rank=2,
        path_id="path-printer",
        score=42.0,
        severity="medium",
        hop_count=2,
        privilege_gain=10.0,
        crown_jewel_bonus=20.0,
        verified_controls_count=1,
        unknown_controls_count=0,
        entry_key="workstation:pc-1",
        target_key="server:print-spooler",
        target_name="Print Spooler",
        path_keys=["workstation:pc-1", "server:print-spooler"],
        attack_techniques=["T1021 Remote Services"],
        hops=[],
        summary="Workstation -> Print Spooler",
    )

    view = resolve_estate_link_inheritance(
        estate_project_id=uuid.uuid4(),
        estate_project_name="Corp IT Estate",
        estate_node=portal,
        ranked_paths=[p1, p_other],
        coverage_gaps=["T1190: network.firewall_deny_present=false"],
    )
    assert view.linked is True
    assert view.estate_node_key == unrelated.stable_key.replace(
        "server:print-spooler", "application_asset:portal-web"
    )
    assert view.inherited_exposure == "internet"
    assert view.inherited_path_count == 1
    assert view.inherited_threats[0].path_id == "path-portal-db"
    assert "T1190" in view.inherited_threats[0].attack_techniques[0]
    assert view.opaque_app_notice == OPAQUE_APP_DISCLAIMER
