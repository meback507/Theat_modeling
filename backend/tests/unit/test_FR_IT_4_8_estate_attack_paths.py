"""Step 40 TDD unit tests: Estate attack-path traversal, ATT&CK tagging, ranking & unknown controls.

Requirements: FR-IT-4, FR-IT-8, FR-IT-6, AGENTS.md Rules 1, 2.
"""

from __future__ import annotations

import uuid

from tmp.core.model.enums import FactStatus, Layer
from tmp.core.model.provenance import EvidenceInput
from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER
from tmp.estate.paths import (
    EstateGraphEdge,
    EstateGraphFact,
    EstateGraphNode,
    rank_estate_paths_in_memory,
)


def _ev(ref: str = "fw.json") -> EvidenceInput:
    return EvidenceInput(kind="file", ref=ref, range={"start_line": 1, "end_line": 1})


def test_FR_IT_4_8_attack_paths_rank_by_privilege_crown_jewel_and_length() -> None:
    """FR-IT-4/8: Shorter high-privilege crown-jewel paths rank ahead of longer/lower paths."""
    vpn = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="firewall:vpn-gw",
        node_type="firewall",
        name="VPN Gateway",
        layer=Layer.DEPLOYMENT_ENV,
        attrs={"exposure": "internet"},
        evidence=(_ev("fw.json"),),
    )
    jump = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="server:jumpbox",
        node_type="server",
        name="Admin Jumpbox",
        layer=Layer.DEPLOYMENT_ENV,
        evidence=(_ev("cmdb.csv"),),
    )
    ws = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="workstation:eng-01",
        node_type="workstation",
        name="Eng Laptop",
        layer=Layer.DEPLOYMENT_ENV,
        evidence=(_ev("cmdb.csv"),),
    )
    svc = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="privileged_account:svc-backup",
        node_type="privileged_account",
        name="Backup Tier-0 Account",
        layer=Layer.IDENTITY_ACCESS,
        attrs={"tier": "tier0"},
        evidence=(_ev("ad.json"),),
    )
    backup = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="server:backup-vault",
        node_type="server",
        name="Immutable Backup Vault",
        layer=Layer.DATA,
        attrs={"crown_jewel": True, "criticality": "critical"},
        evidence=(_ev("cmdb.csv"),),
    )
    reports = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="server:staging-reports",
        node_type="server",
        name="Staging Reports",
        layer=Layer.DEPLOYMENT_ENV,
        attrs={"crown_jewel": True, "criticality": "low"},
        evidence=(_ev("cmdb.csv"),),
    )

    edges = [
        # Direct short Tier-0 path (3 hops): vpn -> jump -> svc-backup -> backup-vault
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="reachability",
            src_id=vpn.id,
            dst_id=jump.id,
            attrs={"port": 22, "protocol": "ssh"},
            evidence=(_ev("flows.csv"),),
        ),
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="permission_trust",
            src_id=jump.id,
            dst_id=svc.id,
            attrs={"role": "BackupOperator"},
            evidence=(_ev("ad.json"),),
        ),
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="admin_access",
            src_id=svc.id,
            dst_id=backup.id,
            attrs={"protocol": "Kerberos"},
            evidence=(_ev("ad.json"),),
        ),
        # Longer lower-criticality path (4 hops): vpn -> jump -> ws -> staging-reports
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="reachability",
            src_id=jump.id,
            dst_id=ws.id,
            attrs={"port": 443, "protocol": "https"},
            evidence=(_ev("fw.json"),),
        ),
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="data_flow",
            src_id=ws.id,
            dst_id=reports.id,
            attrs={"protocol": "https"},
            evidence=(_ev("flows.csv"),),
        ),
        # Introduce a cycle back from backup -> jump to prove cycle-free traversal
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="reachability",
            src_id=backup.id,
            dst_id=jump.id,
            evidence=(_ev("flows.csv"),),
        ),
    ]

    facts = [
        EstateGraphFact(
            subject_id=svc.id,
            key="authn.mfa_enforced",
            value={"unknown": True, "origin": "observed"},
            status=FactStatus.UNKNOWN,
            searched=("ad_entra_conditional_access",),
        )
    ]

    ranked = rank_estate_paths_in_memory(
        nodes=[vpn, jump, ws, svc, backup, reports],
        edges=edges,
        facts=facts,
        crown_jewel_keys={"server:backup-vault", "server:staging-reports"},
    )
    assert len(ranked) >= 2
    top = ranked[0]
    assert top.rank == 1
    assert top.target_key == "server:backup-vault"
    assert top.hop_count == 3
    assert top.path_keys == [
        "firewall:vpn-gw",
        "server:jumpbox",
        "privileged_account:svc-backup",
        "server:backup-vault",
    ]
    assert top.score > ranked[1].score
    assert top.unknown_controls_count >= 1
    assert any(t.startswith("T1021") or t.startswith("T1190") for t in top.attack_techniques)
    assert any(t.startswith("T1078") or t.startswith("T1484") for t in top.attack_techniques)
    assert all(hop.evidence_refs for hop in top.hops)
    assert ranked[0].opaque_app_notice == OPAQUE_APP_DISCLAIMER


def test_FR_IT_4_verified_controls_lower_score_while_unknown_never_lowers() -> None:
    """Verified MFA/firewall controls reduce path score; unknown controls never reduce it."""
    fw = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="firewall:edge",
        node_type="firewall",
        name="Edge",
        attrs={"exposure": "internet"},
        evidence=(_ev(),),
    )
    acct = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="privileged_account:admin",
        node_type="privileged_account",
        name="Admin",
        attrs={"tier": "tier0"},
        evidence=(_ev(),),
    )
    target = EstateGraphNode(
        id=uuid.uuid4(),
        stable_key="server:erp-db",
        node_type="server",
        name="ERP DB",
        attrs={"crown_jewel": True, "criticality": "critical"},
        evidence=(_ev(),),
    )
    edges = [
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="reachability",
            src_id=fw.id,
            dst_id=acct.id,
            evidence=(_ev(),),
        ),
        EstateGraphEdge(
            id=uuid.uuid4(),
            edge_type="admin_access",
            src_id=acct.id,
            dst_id=target.id,
            evidence=(_ev(),),
        ),
    ]

    with_unknown = rank_estate_paths_in_memory(
        nodes=[fw, acct, target],
        edges=edges,
        facts=[
            EstateGraphFact(
                subject_id=acct.id,
                key="authn.mfa_enforced",
                value={"unknown": True},
                status=FactStatus.UNKNOWN,
                searched=("conditional_access",),
            )
        ],
        crown_jewel_keys={"server:erp-db"},
    )
    with_verified_mfa = rank_estate_paths_in_memory(
        nodes=[fw, acct, target],
        edges=edges,
        facts=[
            EstateGraphFact(
                subject_id=acct.id,
                key="authn.mfa_enforced",
                value={"value": True, "origin": "observed"},
                status=FactStatus.CONFIRMED,
            )
        ],
        crown_jewel_keys={"server:erp-db"},
    )
    assert with_verified_mfa[0].score < with_unknown[0].score
    assert with_verified_mfa[0].verified_controls_count >= 1
    assert with_unknown[0].verified_controls_count == 0
