"""Step 18 unit tests: deterministic risk scoring, overrides, controls/residual risk, 360 coverage.

Requirements: FR-T-6, FR-T-7, FR-T-10.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest

from tmp.core.common.exceptions import ValidationError
from tmp.core.model.enums import FactStatus, Layer, Severity
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.risk import (
    RiskOverrideInput,
    RiskSettingsConfig,
    build_risk_override_record,
    compute_deterministic_risk_score,
)
from tmp.engine.controls import (
    ControlAssessment,
    compute_residual_risk,
    evaluate_threat_controls,
)
from tmp.engine.coverage360 import (
    CoverageEvidenceInput,
    CoverageFactInput,
    CoverageThreatInput,
    build_coverage_360,
)


def test_FR_T_6_deterministic_scoring_is_repeatable_and_config_driven() -> None:
    """FR-T-6: Identical factors produce identical scores and levels across all methods."""
    settings_q = RiskSettingsConfig(method="qualitative_matrix")
    factors = {
        "likelihood": 4,
        "impact": 5,
        "exposure": "internet",
        "skill_required": "low",
        "authn_required": "none",
        "data_class": "pii",
        "scope": "tenant_wide",
    }

    first = compute_deterministic_risk_score(
        settings=settings_q,
        likelihood=4,
        impact=5,
        factors=factors,
    )
    for _ in range(5):
        again = compute_deterministic_risk_score(
            settings=settings_q,
            likelihood=4,
            impact=5,
            factors=factors,
        )
        assert again == first
    assert first.risk_score == pytest.approx(20.0)
    assert first.risk_level == Severity.CRITICAL

    low_res = compute_deterministic_risk_score(
        settings=settings_q,
        likelihood=1,
        impact=2,
        factors=factors,
    )
    assert low_res.risk_score == pytest.approx(2.0)
    assert low_res.risk_level == Severity.INFO

    # DREAD scoring deterministically uses 5 sub-factors on 0..10 scale
    dread_cfg = RiskSettingsConfig(method="dread")
    dread_factors = {
        "damage": 5,
        "reproducibility": 4,
        "exploitability": 5,
        "affected_users": 4,
        "discoverability": 4,
    }
    d1 = compute_deterministic_risk_score(
        settings=dread_cfg,
        likelihood=4,
        impact=5,
        factors=dread_factors,
    )
    d2 = compute_deterministic_risk_score(
        settings=dread_cfg,
        likelihood=4,
        impact=5,
        factors=dread_factors,
    )
    assert d1 == d2
    assert d1.risk_score == pytest.approx(8.8)
    assert d1.risk_level == Severity.HIGH

    # CVSS-like deterministic scoring from factors
    cvss_cfg = RiskSettingsConfig(method="cvss_like")
    c1 = compute_deterministic_risk_score(
        settings=cvss_cfg,
        likelihood=5,
        impact=5,
        factors=factors,
    )
    assert (
        c1.risk_score
        == compute_deterministic_risk_score(
            settings=cvss_cfg,
            likelihood=5,
            impact=5,
            factors=factors,
        ).risk_score
    )
    assert c1.risk_level in {Severity.HIGH, Severity.CRITICAL}


def test_FR_T_6_risk_override_requires_non_empty_reason() -> None:
    """FR-T-6: Human risk overrides require a non-empty reason and compute deterministic score."""
    cfg = RiskSettingsConfig(method="qualitative_matrix")
    actor = uuid.uuid4()

    with pytest.raises(ValidationError):
        build_risk_override_record(
            override=RiskOverrideInput(likelihood=2, impact=3, reason="   "),
            settings=cfg,
            actor_user_id=actor,
            now=dt.datetime.now(dt.UTC),
        )

    rec, scored = build_risk_override_record(
        override=RiskOverrideInput(
            likelihood=2,
            impact=4,
            factors={"exposure": "vpc_only", "mitigating_context": "behind mTLS gateway"},
            reason="Internal-only endpoint behind mTLS ingress gateway.",
        ),
        settings=cfg,
        actor_user_id=actor,
        now=dt.datetime.now(dt.UTC),
    )
    assert scored.risk_score == pytest.approx(8.0)
    assert scored.risk_level == Severity.MEDIUM
    assert rec["reason"] == "Internal-only endpoint behind mTLS ingress gateway."
    assert rec["overridden_by"] == str(actor)


def test_FR_T_7_controls_mapping_verified_presence_and_residual_risk() -> None:
    """FR-T-7: Only verified present control facts lower residual risk; unknown does not."""
    target_id = uuid.uuid4()
    present_fact_id = uuid.uuid4()
    proposed_fact_id = uuid.uuid4()

    # Case 1: Confirmed control.present fact covering target lowers CRITICAL -> HIGH / MEDIUM
    assessments_present = evaluate_threat_controls(
        threat_weakness_class="broken_object_level_authorization",
        threat_layer=Layer.IDENTITY_ACCESS,
        existing_control_ids=["MIT-AUTHZ-OBJ"],
        target_node_ids=[target_id],
        node_facts=[
            (target_id, present_fact_id, "authz.object_level_check", True, FactStatus.CONFIRMED),
        ],
        control_node_facts=[
            (
                {target_id},
                present_fact_id,
                "control.present",
                {"control_id": "MIT-AUTHZ-OBJ", "enforced_at": "gateway", "scope": "target"},
                FactStatus.CONFIRMED,
            )
        ],
        catalog_standards={
            "MIT-AUTHZ-OBJ": ["owasp_asvs:ASVS-4.2.1", "nist_800_53:NIST-AC-3"],
        },
    )
    assert len(assessments_present) == 1
    assert assessments_present[0].control_id == "MIT-AUTHZ-OBJ"
    assert assessments_present[0].status == "present"
    assert assessments_present[0].evidence_fact_id == present_fact_id
    assert "owasp_asvs:ASVS-4.2.1" in assessments_present[0].standard_refs

    res_full = compute_residual_risk(Severity.CRITICAL, assessments_present)
    assert res_full == Severity.MEDIUM

    # Case 2: Unconfirmed PROPOSED fact MUST NOT count as present control!
    assessments_unconfirmed = evaluate_threat_controls(
        threat_weakness_class="broken_object_level_authorization",
        threat_layer=Layer.IDENTITY_ACCESS,
        existing_control_ids=["MIT-AUTHZ-OBJ"],
        target_node_ids=[target_id],
        node_facts=[
            (target_id, proposed_fact_id, "authz.object_level_check", True, FactStatus.PROPOSED),
        ],
        control_node_facts=[],
        catalog_standards={},
    )
    assert assessments_unconfirmed[0].status == "proposed"
    assert compute_residual_risk(Severity.CRITICAL, assessments_unconfirmed) == Severity.CRITICAL

    # Case 3: Confirmed value=False records explicit 'absent' control
    assessments_absent = evaluate_threat_controls(
        threat_weakness_class="cleartext_transport",
        threat_layer=Layer.DEPLOYMENT_ENV,
        existing_control_ids=[],
        target_node_ids=[target_id],
        node_facts=[
            (target_id, present_fact_id, "transport.tls", False, FactStatus.CONFIRMED),
        ],
        control_node_facts=[],
        catalog_standards={"MIT-TLS": ["owasp_asvs:ASVS-9.1", "nist_800_53:NIST-SC-8"]},
    )
    assert assessments_absent[0].control_id == "MIT-TLS"
    assert assessments_absent[0].status == "absent"
    assert compute_residual_risk(Severity.HIGH, assessments_absent) == Severity.HIGH

    # Case 4: Partial present (1 of 2 controls present) drops by 1 severity step
    partial_risk = compute_residual_risk(
        Severity.CRITICAL,
        [
            ControlAssessment(control_id="MIT-AUTHZ-OBJ", status="present"),
            ControlAssessment(control_id="MIT-AUDIT-LOG", status="proposed"),
        ],
    )
    assert partial_risk == Severity.HIGH


def test_FR_T_10_coverage_matrix_marks_no_evidence_layers_not_assessed_hatched() -> None:
    """FR-T-10: 360 matrix covers all 9 layers and flags zero-evidence layers as hatched."""
    f1 = uuid.uuid4()
    f2 = uuid.uuid4()
    ev1 = EvidenceInput(kind="file", ref="app/orders.py", range={"start_line": 1, "end_line": 5})
    ev2 = EvidenceInput(kind="file", ref="app/orders.py", range={"start_line": 6, "end_line": 10})
    ev3 = EvidenceInput(kind="file", ref="app/auth.py", range={"start_line": 1, "end_line": 4})

    matrix = build_coverage_360(
        facts=[
            CoverageFactInput(id=f1, layer=Layer.IDENTITY_ACCESS, status=FactStatus.CONFIRMED),
            CoverageFactInput(id=f2, layer=Layer.DESIGN_CODE, status=FactStatus.UNKNOWN),
        ],
        evidence=[
            CoverageEvidenceInput(owner_id=f1, layer=Layer.IDENTITY_ACCESS, item=ev1),
            CoverageEvidenceInput(owner_id=f1, layer=Layer.IDENTITY_ACCESS, item=ev2),
            CoverageEvidenceInput(owner_id=uuid.uuid4(), layer=Layer.IDENTITY_ACCESS, item=ev3),
        ],
        threats=[
            CoverageThreatInput(
                layer=Layer.IDENTITY_ACCESS,
                risk_level=Severity.CRITICAL,
                verified=True,
            ),
            CoverageThreatInput(
                layer=Layer.DESIGN_CODE,
                risk_level=Severity.MEDIUM,
                verified=False,
            ),
        ],
        target_per_layer={layer: 3 for layer in Layer},
    )

    by_layer = {row.layer: row for row in matrix.layers}
    assert len(by_layer) == 9
    # identity_access has 3 evidence items -> assessed & not hatched
    id_row = by_layer[Layer.IDENTITY_ACCESS]
    assert id_row.status == "assessed"
    assert id_row.hatched is False
    assert id_row.evidence_count == 3
    assert id_row.threat_count == 1
    assert id_row.high_critical_count == 1

    # design_code has 1 unknown fact and 0 evidence -> MUST be not_assessed & hatched!
    dc_row = by_layer[Layer.DESIGN_CODE]
    assert dc_row.status == "not_assessed"
    assert dc_row.hatched is True
    assert dc_row.evidence_count == 0
    assert dc_row.threat_count == 1

    # ai_components has zero facts/evidence/threats -> not_assessed & hatched
    ai_row = by_layer[Layer.AI_COMPONENTS]
    assert ai_row.status == "not_assessed"
    assert ai_row.hatched is True
    assert matrix.layers_not_assessed == 8
    assert matrix.layers_assessed == 1


def test_FR_T_7_control_branch_edges_and_risk_matrix_overrides() -> None:
    """FR-T-6, FR-T-7: Cover substring control suggestions, layer fallback, and matrix cells."""
    from tmp.engine.controls import suggest_control_ids

    assert suggest_control_ids(weakness_class="orm_sql_injection", layer=Layer.DATA) == [
        "MIT-INPUT-PARAM"
    ]
    assert suggest_control_ids(weakness_class=None, layer=Layer.SUPPLY_CHAIN) == ["MIT-PIN-DEPS"]

    tid = uuid.uuid4()
    fid = uuid.uuid4()
    # Confirmed boolean control.present (True & False) + node_fact present without control node
    ev_true = evaluate_threat_controls(
        threat_weakness_class="missing_backup",
        threat_layer=Layer.OPERATIONS,
        existing_control_ids=[],
        target_node_ids=[tid],
        node_facts=[],
        control_node_facts=[({tid}, fid, "control.present", True, FactStatus.CONFIRMED)],
        catalog_standards={},
    )
    assert ev_true[0].status == "present"

    ev_false = evaluate_threat_controls(
        threat_weakness_class="missing_backup",
        threat_layer=Layer.OPERATIONS,
        existing_control_ids=[],
        target_node_ids=[tid],
        node_facts=[],
        control_node_facts=[
            ({tid}, fid, "control.present", {"present": False}, FactStatus.CONFIRMED)
        ],
        catalog_standards={},
    )
    assert ev_false[0].status == "absent"

    ev_node_present = evaluate_threat_controls(
        threat_weakness_class="cleartext_transport",
        threat_layer=Layer.DEPLOYMENT_ENV,
        existing_control_ids=[],
        target_node_ids=[tid],
        node_facts=[(tid, fid, "transport.tls", True, FactStatus.CONFIRMED)],
        control_node_facts=[],
        catalog_standards={},
    )
    assert ev_node_present[0].status == "present"
    assert compute_residual_risk(Severity.INFO, ev_node_present) == Severity.INFO

    # Matrix cell override + invalid thresholds guard
    cfg = RiskSettingsConfig(override_matrix={"1_1": Severity.HIGH})
    assert (
        compute_deterministic_risk_score(settings=cfg, likelihood=1, impact=1).risk_level
        == Severity.HIGH
    )

    with pytest.raises(ValueError):
        RiskSettingsConfig(low_min=10.0, medium_min=5.0, high_min=12.0, critical_min=20.0)
