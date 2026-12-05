"""Step 39 TDD unit tests: Six IT Estate ingestors, design-vs-observed conflicts & opaque apps.

Requirements: FR-IT-2, FR-IT-6, FR-IT-7, AGENTS.md Rules 1, 2, 5.
"""

from __future__ import annotations

import json

import pytest

from tmp.core.common.exceptions import ValidationError
from tmp.core.model.enums import FactStatus
from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER
from tmp.estate.ingestors import (
    ESTATE_SOURCE_KINDS,
    merge_estate_ingestions,
    parse_estate_source,
)


def test_FR_IT_2_all_six_estate_ingestors_extract_evidence_backed_graph() -> None:
    """FR-IT-2: Parse firewall, AD/Entra, CMDB, cloud snapshot, flow log, and IaC cleanly."""
    assert set(ESTATE_SOURCE_KINDS) == {
        "firewall",
        "ad_entra",
        "cmdb",
        "cloud_snapshot",
        "flow_log",
        "iac",
    }

    fw_csv = (
        "rule_id,action,src_zone,dst_zone,protocol,port,target_host\n"
        "fw-1,allow,vpn-gateway,app-subnet,tcp,443,app-portal\n"
        "fw-2,deny,internet-dmz,backup-subnet,tcp,445,backup-vault\n"
    )
    fw_res = parse_estate_source(
        source_kind="firewall",
        filename="edge-fw.csv",
        content=fw_csv.encode("utf-8"),
        origin="design",
    )
    assert any(n.node_type == "firewall" for n in fw_res.nodes)
    assert any(
        e.edge_type == "reachability"
        and e.src_key == "subnet:vpn-gateway"
        and e.dst_key == "subnet:app-subnet"
        for e in fw_res.edges
    )
    assert all(ev.evidence.ref == "edge-fw.csv" for ev in fw_res.edges)

    ad_json = json.dumps(
        {
            "idp": {"id": "entra-corp", "name": "Entra ID Corp"},
            "accounts": [
                {"id": "svc-deploy", "name": "CI Deploy Principal", "tier": "tier0", "mfa": False},
                {"id": "admin-ops", "name": "Ops Breakglass", "tier": "tier0"},
            ],
            "trusts": [
                {
                    "src": "privileged_account:svc-deploy",
                    "dst": "server:dc-01",
                    "edge_type": "admin_access",
                    "protocol": "Kerberos",
                },
                {
                    "src": "identity_provider:entra-corp",
                    "dst": "cloud_account:aws-prod",
                    "edge_type": "permission_trust",
                    "role": "OrganizationAdmin",
                },
            ],
        }
    ).encode("utf-8")
    ad_res = parse_estate_source(
        source_kind="ad_entra",
        filename="entra-export.json",
        content=ad_json,
    )
    assert any(n.stable_key == "identity_provider:entra-corp" for n in ad_res.nodes)
    assert any(n.stable_key == "privileged_account:svc-deploy" for n in ad_res.nodes)
    assert any(e.edge_type == "admin_access" and e.dst_key == "server:dc-01" for e in ad_res.edges)
    # Missing MFA field stays unknown with non-empty searched[], never defaulted True
    unknown_mfa = [
        f
        for f in ad_res.facts
        if f.subject_key == "privileged_account:admin-ops" and f.key == "authn.mfa_enforced"
    ]
    assert len(unknown_mfa) == 1
    assert unknown_mfa[0].status == FactStatus.UNKNOWN
    assert unknown_mfa[0].searched

    cmdb_csv = (
        "asset_id,asset_type,name,subnet,criticality,data_classes,crown_jewel\n"
        "backup-vault,server,Immutable Backup Server,backup-subnet,critical,pii|financial,true\n"
        "billing-app,application,Billing Portal,app-subnet,high,financial,false\n"
        "exec-laptop,workstation,CFO Workstation,corp-lan,medium,internal,false\n"
    )
    cmdb_res = parse_estate_source(
        source_kind="cmdb",
        filename="cmdb.csv",
        content=cmdb_csv.encode("utf-8"),
    )
    app_nodes = [n for n in cmdb_res.nodes if n.node_type == "application_asset"]
    assert len(app_nodes) == 1
    assert app_nodes[0].attrs["opaque"] is True
    assert app_nodes[0].attrs["application_depth"] == "none"
    assert app_nodes[0].attrs["opaque_notice"] == OPAQUE_APP_DISCLAIMER

    snap_json = json.dumps(
        {
            "account_id": "aws-prod",
            "account_name": "Production AWS",
            "clusters": [{"id": "eks-core", "name": "Core EKS"}],
            "saas_tenants": [{"id": "m365-corp", "name": "M365 Tenant"}],
            "findings": [
                {
                    "subject_key": "subnet:app-subnet",
                    "key": "network.ssh_exposed",
                    "value": True,
                }
            ],
        }
    ).encode("utf-8")
    snap_res = parse_estate_source(
        source_kind="cloud_snapshot",
        filename="aws-snapshot.json",
        content=snap_json,
    )
    assert any(n.stable_key == "cloud_account:aws-prod" for n in snap_res.nodes)
    assert any(n.stable_key == "cluster:eks-core" for n in snap_res.nodes)
    assert any(n.stable_key == "saas_tenant:m365-corp" for n in snap_res.nodes)

    flow_csv = (
        "src,dst,port,protocol,action,bytes\n"
        "server:vpn-gateway,privileged_account:svc-deploy,22,ssh,ACCEPT,42000\n"
        "subnet:internet-dmz,subnet:app-subnet,22,ssh,ACCEPT,12800\n"
    )
    flow_res = parse_estate_source(
        source_kind="flow_log",
        filename="vpc-flows.csv",
        content=flow_csv.encode("utf-8"),
    )
    assert any(e.edge_type == "reachability" for e in flow_res.edges)
    assert any(
        f.subject_key == "subnet:app-subnet"
        and f.key == "network.ssh_exposed"
        and f.value is True
        and f.origin == "observed"
        for f in flow_res.facts
    )

    tf_bytes = (
        b'resource "aws_security_group" "app_sg" {\n'
        b'  name = "app-subnet"\n'
        b'  description = "SSH disabled in Terraform"\n'
        b"}\n"
    )
    iac_res = parse_estate_source(
        source_kind="iac",
        filename="network.tf",
        content=tf_bytes,
        origin="design",
    )
    assert iac_res.origin == "design"
    assert iac_res.nodes or iac_res.facts


def test_FR_IT_7_FR_IT_6_merge_detects_design_vs_observed_conflict_and_preserves_opaque_apps() -> (
    None
):
    """FR-IT-7/6: Merging design firewall + observed flow log flags conflict & keeps apps opaque."""
    fw_design = parse_estate_source(
        source_kind="firewall",
        filename="fw-policy.json",
        content=json.dumps(
            {
                "rules": [
                    {
                        "id": "deny-ssh-app",
                        "action": "deny",
                        "src": "subnet:internet-dmz",
                        "dst": "subnet:app-subnet",
                        "port": 22,
                        "protocol": "ssh",
                    }
                ]
            }
        ).encode("utf-8"),
        origin="design",
    )
    flow_obs = parse_estate_source(
        source_kind="flow_log",
        filename="flows.csv",
        content=(
            b"src,dst,port,protocol,action,bytes\n"
            b"subnet:internet-dmz,subnet:app-subnet,22,ssh,ACCEPT,9000\n"
        ),
        origin="observed",
    )
    cmdb = parse_estate_source(
        source_kind="cmdb",
        filename="cmdb.csv",
        content=(
            b"asset_id,asset_type,name,subnet,criticality,data_classes,crown_jewel\n"
            b"hr-app,application,HR SaaS Portal,app-subnet,high,pii,false\n"
        ),
    )

    merged = merge_estate_ingestions([fw_design, flow_obs, cmdb])
    assert any(
        c.subject_key == "subnet:app-subnet"
        and c.fact_key == "network.ssh_exposed"
        and c.design_value is False
        and c.observed_value is True
        for c in merged.conflicts
    )
    assert merged.opaque_app_count == 1
    assert merged.opaque_app_notice == OPAQUE_APP_DISCLAIMER


def test_FR_IT_2_invalid_estate_source_raises_validation_error() -> None:
    """Unsupported source kinds or malformed JSON/CSV raise ValidationError safely."""
    with pytest.raises(ValidationError):
        parse_estate_source(
            source_kind="unknown_src",
            filename="bad.json",
            content=b"{}",
        )
    with pytest.raises(ValidationError):
        parse_estate_source(
            source_kind="cloud_snapshot",
            filename="broken.json",
            content=b"{not-valid-json",
        )
