"""Unit tests for Step 41: IT Estate ATT&CK coverage map, exports & boundaries.

Requirements: FR-IT-5, FR-IT-6, FR-IT-8.
"""

from __future__ import annotations

import ast
import csv
import io
import json
import uuid
from pathlib import Path

import pytest

from tmp.core.common.exceptions import ValidationError
from tmp.core.model.enums import FactStatus, Layer
from tmp.core.model.provenance import EvidenceInput
from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER, EstateOriginConflict, EstateScope
from tmp.estate.coverage import (
    EstateAttackCoverageMap,
    build_estate_attack_coverage_map,
)
from tmp.estate.exports import render_estate_export
from tmp.estate.paths import (
    EstateGraphEdge,
    EstateGraphFact,
    EstateGraphNode,
    rank_estate_paths_in_memory,
)


def _ev(ref: str = "fw.csv") -> EvidenceInput:
    return EvidenceInput(kind="file", ref=ref, range={"start_line": 1, "end_line": 1})


def _build_fixture_graph():
    fw_id = uuid.uuid4()
    jump_id = uuid.uuid4()
    adm_id = uuid.uuid4()
    app_id = uuid.uuid4()
    db_id = uuid.uuid4()

    nodes = [
        EstateGraphNode(
            id=fw_id,
            stable_key="firewall:internet-gw",
            node_type="firewall",
            name="Internet Gateway",
            layer=Layer.DEPLOYMENT_ENV,
            attrs={"exposure": "internet"},
            evidence=(_ev("fw.csv"),),
        ),
        EstateGraphNode(
            id=jump_id,
            stable_key="server:jump-01",
            node_type="server",
            name="Jump Bastion",
            layer=Layer.DEPLOYMENT_ENV,
            attrs={},
            evidence=(_ev("fw.csv"),),
        ),
        EstateGraphNode(
            id=adm_id,
            stable_key="privileged_account:tier0-adm",
            node_type="privileged_account",
            name="Tier0 Admin",
            layer=Layer.IDENTITY_ACCESS,
            attrs={"tier": "tier0"},
            evidence=(_ev("ad.json"),),
        ),
        EstateGraphNode(
            id=app_id,
            stable_key="application_asset:checkout-app",
            node_type="application_asset",
            name="=Checkout Web (Opaque)",
            layer=Layer.DEPLOYMENT_ENV,
            attrs={"opaque": True, "no_application_depth": True, "criticality": "high"},
            evidence=(_ev("cmdb.csv"),),
        ),
        EstateGraphNode(
            id=db_id,
            stable_key="server:billing-db",
            node_type="server",
            name="Billing Crown Jewel DB",
            layer=Layer.DATA,
            attrs={"crown_jewel": True, "criticality": "critical"},
            evidence=(_ev("cmdb.csv"),),
        ),
    ]
    edges = [
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="reachability",
            src_id=fw_id,
            dst_id=jump_id,
            attrs={"protocol": "tcp", "port": 22},
            evidence=(_ev("fw.csv"),),
        ),
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="admin_access",
            src_id=jump_id,
            dst_id=adm_id,
            attrs={"protocol": "kerberos"},
            evidence=(_ev("ad.json"),),
        ),
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="reachability",
            src_id=adm_id,
            dst_id=db_id,
            attrs={"protocol": "tcp", "port": 5432},
            evidence=(_ev("flow.csv"),),
        ),
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="reachability",
            src_id=fw_id,
            dst_id=app_id,
            attrs={"protocol": "tcp", "port": 443},
            evidence=(_ev("fw.csv"),),
        ),
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="data_flow",
            src_id=app_id,
            dst_id=db_id,
            attrs={"protocol": "tls"},
            evidence=(_ev("cmdb.csv"),),
        ),
    ]
    facts = [
        EstateGraphFact(
            subject_id=fw_id,
            key="network.firewall_deny_present",
            value={"value": True, "origin": "design"},
            status=FactStatus.CONFIRMED,
        ),
        EstateGraphFact(
            subject_id=jump_id,
            key="network.ssh_exposed",
            value={"value": True, "origin": "observed"},
            status=FactStatus.PROPOSED,
        ),
        EstateGraphFact(
            subject_id=adm_id,
            key="authn.mfa_enforced",
            value={"value": False, "origin": "observed"},
            status=FactStatus.PROPOSED,
            searched=("ad_entra_conditional_access",),
        ),
        EstateGraphFact(
            subject_id=app_id,
            key="endpoint.edr_present",
            value={"unknown": True, "origin": "observed"},
            status=FactStatus.UNKNOWN,
            searched=("cmdb_agent_inventory",),
        ),
    ]
    paths = rank_estate_paths_in_memory(
        nodes=nodes,
        edges=edges,
        facts=facts,
        crown_jewel_keys={"server:billing-db"},
    )
    return nodes, edges, facts, paths


def test_fr_it_5_6_coverage_map_classifies_covered_gap_and_unknown_strictly() -> None:
    nodes, _edges, facts, paths = _build_fixture_graph()
    cov: EstateAttackCoverageMap = build_estate_attack_coverage_map(
        paths=paths,
        nodes=nodes,
        facts=facts,
    )

    assert cov.opaque_app_notice == OPAQUE_APP_DISCLAIMER
    assert cov.opaque_app_count == 1
    assert cov.total_techniques == len(cov.items)
    assert cov.total_techniques > 0
    assert (cov.covered_count + cov.partial_count + cov.gap_count + cov.unknown_count) == (
        cov.total_techniques
    )

    by_id = {item.technique_id: item for item in cov.items}
    # Admin access path to Tier0 without MFA -> gap or partial (never covered!)
    assert "T1078.002" in by_id
    t1078 = by_id["T1078.002"]
    assert t1078.status in {"gap", "partial"}
    assert any("authn.mfa_enforced" in g for g in t1078.controls_gaps)

    # Every unknown technique MUST provide non-empty searched[] and never collapse to covered
    unknown_items = [item for item in cov.items if item.status == "unknown"]
    assert unknown_items
    for item in unknown_items:
        assert item.searched


def test_fr_it_5_all_unknown_never_defaults_to_covered() -> None:
    gw = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="firewall:edge",
        node_type="firewall",
        name="Edge",
        layer=Layer.DEPLOYMENT_ENV,
        attrs={},
        evidence=(_ev(),),
    )
    srv = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="server:core",
        node_type="server",
        name="Core Server",
        layer=Layer.DEPLOYMENT_ENV,
        attrs={"crown_jewel": True, "criticality": "critical"},
        evidence=(_ev(),),
    )
    edge = EstateGraphEdge(
        id=uuid.uuid4(),
        edge_type="reachability",
        src_id=gw.id,
        dst_id=srv.id,
        attrs={"protocol": "tcp", "port": 22},
        evidence=(_ev(),),
    )
    unknown_fact = EstateGraphFact(
        subject_id=srv.id,
        key="endpoint.edr_present",
        value={"unknown": True},
        status=FactStatus.UNKNOWN,
        searched=("edr_console_inventory",),
    )
    paths = rank_estate_paths_in_memory(nodes=[gw, srv], edges=[edge], facts=[unknown_fact])
    cov = build_estate_attack_coverage_map(paths=paths, nodes=[gw, srv], facts=[unknown_fact])

    assert cov.covered_count == 0
    for item in cov.items:
        assert item.status != "covered"
        if item.status == "unknown":
            assert item.searched


def test_fr_it_6_8_exports_rank_paths_first_with_disclaimer_and_csv_safety() -> None:
    nodes, _edges, facts, paths = _build_fixture_graph()
    cov = build_estate_attack_coverage_map(paths=paths, nodes=nodes, facts=facts)
    conflicts = [
        EstateOriginConflict(
            subject_key="server:jump-01",
            fact_key="network.ssh_exposed",
            design_value=False,
            observed_value=True,
            design_source="firewall",
            observed_source="flow_log",
        )
    ]
    scope = EstateScope(
        sites=["iad-dc1"],
        networks=["10.0.0.0/16"],
        accounts=["prod-aws"],
        environment_type="hybrid",
        crown_jewels=[],
        opaque_application_assets=["application_asset:checkout-app"],
    )

    md_out = render_estate_export(
        fmt="md",
        project_name="Acme Hybrid Estate",
        version_label="v1",
        scope=scope,
        paths=paths,
        coverage=cov,
        conflicts=conflicts,
    )
    md_text = md_out.content_bytes.decode("utf-8")
    assert OPAQUE_APP_DISCLAIMER in md_text
    assert md_text.index("Ranked Attack Paths") < md_text.index("ATT&CK Control Coverage")
    assert "| 1 |" in md_text or "Rank 1" in md_text

    json_out = render_estate_export(
        fmt="json",
        project_name="Acme Hybrid Estate",
        version_label="v1",
        scope=scope,
        paths=paths,
        coverage=cov,
        conflicts=conflicts,
    )
    json_payload = json.loads(json_out.content_bytes.decode("utf-8"))
    assert json_payload["primary_output_kind"] == "attack_path"
    assert json_payload["opaque_app_notice"] == OPAQUE_APP_DISCLAIMER
    assert len(json_payload["ranked_attack_paths"]) == len(paths)
    assert json_payload["ranked_attack_paths"][0]["rank"] == 1
    assert json_payload["coverage_map"]["total_techniques"] == cov.total_techniques
    assert len(json_payload["design_vs_observed_conflicts"]) == 1

    csv_out = render_estate_export(
        fmt="csv",
        project_name="Acme Hybrid Estate",
        version_label="v1",
        scope=scope,
        paths=paths,
        coverage=cov,
        conflicts=conflicts,
    )
    csv_text = csv_out.content_bytes.decode("utf-8")
    assert OPAQUE_APP_DISCLAIMER in csv_text
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == len(paths)
    assert rows[0]["rank"] == "1"
    # Neutralize spreadsheet formula prefix on node names beginning with '='
    formula_Summaries = [r["summary"] for r in rows if "=Checkout" in r["summary"]]
    assert all(not cell.startswith("=") for cell in formula_Summaries)

    with pytest.raises(ValidationError):
        render_estate_export(
            fmt="pdf",
            project_name="Acme Hybrid Estate",
            version_label="v1",
            scope=scope,
            paths=paths,
            coverage=cov,
            conflicts=conflicts,
        )


def test_fr_it_boundary_estate_package_does_not_import_vuln_api_or_cli() -> None:
    """Complement import-linter contract #9 by statically verifying tmp.estate AST imports."""
    estate_dir = Path(__file__).resolve().parents[2] / "src" / "tmp" / "estate"
    forbidden_prefixes = ("tmp.vuln", "tmp.api", "tmp.cli")
    for py_file in sorted(estate_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(forbidden_prefixes), (
                        f"{py_file.name} imports forbidden module {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(forbidden_prefixes), (
                    f"{py_file.name} imports forbidden module {node.module}"
                )
