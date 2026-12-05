"""Step 38 TDD unit tests: Estate scope, node/edge catalog, provenance & opaque app guards.

Requirements: FR-IT-1, FR-IT-3, FR-IT-6, FR-IT-7.
"""

from __future__ import annotations

import uuid

import pytest

from tmp.core.common.config import FeatureFlags, load_settings
from tmp.core.common.exceptions import NotFoundError, ValidationError
from tmp.estate.catalog import (
    ESTATE_EDGE_TYPES,
    ESTATE_NODE_TYPES,
    OPAQUE_APP_DISCLAIMER,
    EstateScope,
    annotate_estate_fact,
    build_opaque_application_asset,
    detect_design_vs_observed_conflicts,
    normalize_estate_edge_type,
    normalize_estate_node_type,
    validate_estate_fact_subject_depth,
)
from tmp.estate.service import EstateService


def test_FR_IT_1_estate_scope_validates_sites_networks_accounts_and_crown_jewels() -> None:
    """FR-IT-1: Estate scope validates environment_type, topology anchors, and crown jewels."""
    scope = EstateScope.model_validate(
        {
            "sites": ["hq-campus", "branch-west"],
            "networks": ["10.10.0.0/16", "10.20.0.0/16"],
            "accounts": ["aws:111122223333", "entra:corp.example"],
            "environment_type": "hybrid",
            "crown_jewels": [
                {
                    "asset_key": "server:erp-db-01",
                    "name": "ERP Primary Database",
                    "criticality": "critical",
                    "data_classes": ["financial", "pii"],
                }
            ],
            "data_classes": ["financial", "pii", "credentials"],
        }
    )
    assert scope.environment_type == "hybrid"
    assert len(scope.crown_jewels) == 1
    assert scope.crown_jewels[0].asset_key == "server:erp-db-01"

    # Missing crown jewels must fail validation
    with pytest.raises(ValidationError):
        EstateScope.parse_and_validate(
            {
                "sites": ["hq-campus"],
                "networks": [],
                "accounts": [],
                "environment_type": "on_prem",
                "crown_jewels": [],
                "data_classes": ["internal"],
            }
        )

    # Missing all topology anchors (sites, networks, accounts all empty) fails validation
    with pytest.raises(ValidationError):
        EstateScope.parse_and_validate(
            {
                "sites": [],
                "networks": [],
                "accounts": [],
                "environment_type": "cloud",
                "crown_jewels": [{"asset_key": "cluster:prod", "name": "Prod EKS"}],
                "data_classes": ["pii"],
            }
        )


def test_FR_IT_3_canonical_estate_node_and_edge_types() -> None:
    """FR-IT-3: Catalog supports 9 infra node types, opaque apps, and 4 edge types."""
    expected_nodes = {
        "server",
        "workstation",
        "subnet",
        "firewall",
        "identity_provider",
        "privileged_account",
        "cloud_account",
        "cluster",
        "saas_tenant",
        "application_asset",
    }
    assert expected_nodes <= set(ESTATE_NODE_TYPES)
    assert set(ESTATE_EDGE_TYPES) == {
        "reachability",
        "permission_trust",
        "admin_access",
        "data_flow",
    }

    assert normalize_estate_node_type("Identity Provider") == "identity_provider"
    assert normalize_estate_node_type("SaaS-Tenant") == "saas_tenant"
    assert normalize_estate_edge_type("trusts") == "permission_trust"
    assert normalize_estate_edge_type("permits") == "permission_trust"
    assert normalize_estate_edge_type("admin_access") == "admin_access"

    with pytest.raises(ValidationError):
        normalize_estate_node_type("quantum_router")
    with pytest.raises(ValidationError):
        normalize_estate_edge_type("unknown_rel")


def test_FR_IT_6_opaque_application_assets_carry_disclaimer_and_depth_guard() -> None:
    """FR-IT-6: Estate apps remain opaque assets with explicit no-application-depth markers."""
    opaque_node = build_opaque_application_asset(
        identity="payments-portal",
        name="Payments Portal (Opaque App)",
        criticality="high",
        data_classes=["financial", "pii"],
    )
    assert opaque_node["node_type"] == "application_asset"
    assert opaque_node["stable_key"] == "application_asset:payments-portal"
    assert opaque_node["attrs"]["opaque"] is True
    assert opaque_node["attrs"]["application_depth"] == "none"
    assert opaque_node["attrs"]["opaque_notice"] == OPAQUE_APP_DISCLAIMER
    assert "no application-level depth" in OPAQUE_APP_DISCLAIMER.lower()

    # Code/endpoint depth facts on opaque estate app assets are rejected unless explicitly blocked
    with pytest.raises(ValidationError):
        validate_estate_fact_subject_depth(
            subject_node_type="application_asset",
            fact_key="authz.object_level_check",
        )
    # Infrastructure connectivity / exposure facts remain allowed
    validate_estate_fact_subject_depth(
        subject_node_type="application_asset",
        fact_key="deploy.exposure",
    )


def test_FR_IT_7_design_vs_observed_markers_and_conflict_detection() -> None:
    """FR-IT-7: Estate facts distinguish IaC design intent from observed snapshot reality."""
    design_fact = annotate_estate_fact(
        key="network.ssh_exposed",
        value=False,
        origin="design",
        source_kind="iac",
        searched=["terraform_sg_rules"],
    )
    observed_fact = annotate_estate_fact(
        key="network.ssh_exposed",
        value=True,
        origin="observed",
        source_kind="flow_log",
    )
    assert design_fact.origin == "design"
    assert observed_fact.origin == "observed"
    assert design_fact.searched == ["terraform_sg_rules"]

    conflicts = detect_design_vs_observed_conflicts(
        [design_fact, observed_fact], subject_key="subnet:dmz"
    )
    assert len(conflicts) == 1
    assert conflicts[0].subject_key == "subnet:dmz"
    assert conflicts[0].fact_key == "network.ssh_exposed"
    assert conflicts[0].design_value is False
    assert conflicts[0].observed_value is True

    # Unknown facts without evidence or searched must still be rejected cleanly
    with pytest.raises(ValidationError):
        annotate_estate_fact(
            key="firewall.egress_restricted",
            value=False,
            origin="design",
            source_kind="iac",
            searched=None,
        )


def test_FR_IT_estate_feature_flag_off_blocks_service() -> None:
    """EstateService rejects calls with NotFoundError when features.estate=False."""
    disabled_settings = load_settings().model_copy(update={"features": FeatureFlags(estate=False)})
    svc = EstateService(
        session_factory=None,
        settings=disabled_settings,
    )
    with pytest.raises(NotFoundError):
        svc.get_catalog()
    with pytest.raises(NotFoundError):
        svc.list_estate_projects(tenant_id=uuid.uuid4())
