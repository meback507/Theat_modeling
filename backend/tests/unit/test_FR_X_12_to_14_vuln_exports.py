"""Step 30 unit tests: VEX, prioritized list/SARIF, reports, and model isolation.

Requirements: FR-X-12, FR-X-13, FR-X-14.
"""

from __future__ import annotations

import ast
import csv
import datetime as dt
import io
import json
import uuid
from pathlib import Path

import pytest

from tmp.core.common.exceptions import ValidationError
from tmp.core.model.enums import Severity
from tmp.vuln.exports import (
    VulnExportGroupInput,
    VulnExportSnapshotInput,
    render_vuln_export,
    validate_cyclonedx_vex_document,
    validate_openvex_document,
)
from tmp.vuln.models import VulnDecisionDTO, VulnFindingDTO

SRC_ROOT = Path(__file__).resolve().parents[2] / "src" / "tmp"


def _sample_snapshot(source: str = "platform_model") -> VulnExportSnapshotInput:
    return VulnExportSnapshotInput(
        id=uuid.UUID("01900000-0000-7000-8000-000000000101"),
        tenant_id=uuid.UUID("01900000-0000-7000-8000-000000000001"),
        project_id=uuid.UUID("01900000-0000-7000-8000-000000000010"),
        source=source,
        content_hash="sha256:snap1",
        frozen_at=dt.datetime(2026, 2, 1, 12, 0, tzinfo=dt.UTC),
        otm={
            "otmVersion": "0.2.0",
            "components": [
                {
                    "id": "component:orders-service",
                    "name": "Orders Service",
                    "attributes": {"tmp": {"stable_key": "component:orders-service"}},
                }
            ],
            "threats": [
                {
                    "id": "component:orders-service|CWE-89|network",
                    "name": "SQL injection in OrderRepo",
                    "state": "proposed",
                    "attributes": {
                        "tmp": {
                            "threat_key": "component:orders-service|CWE-89|network",
                            "weakness_class": "CWE-89",
                            "verification": "verified",
                            "target_node_keys": ["component:orders-service"],
                        }
                    },
                },
                {
                    "id": "component:orders-service|CWE-287|network",
                    "name": "Missing MFA on Admin API",
                    "state": "accepted",
                    "attributes": {
                        "tmp": {
                            "threat_key": "component:orders-service|CWE-287|network",
                            "weakness_class": "CWE-287",
                            "verification": "plausible",
                            "target_node_keys": ["component:orders-service"],
                        }
                    },
                },
            ],
        },
        banner=None
        if source != "none"
        else "No architectural context. Ranking uses exploit data only.",
    )


def _sample_groups() -> list[VulnExportGroupInput]:
    gid1 = uuid.UUID("01900000-0000-7000-8000-000000001001")
    gid2 = uuid.UUID("01900000-0000-7000-8000-000000001002")
    gid3 = uuid.UUID("01900000-0000-7000-8000-000000001003")
    now = dt.datetime(2026, 2, 1, 12, 5, tzinfo=dt.UTC)
    return [
        # Dependency finding judged not_affected after verified downgrade approval
        VulnExportGroupInput(
            id=gid1,
            root_cause_key="pkg:cve-2021-44228|log4j-core|2.14.1",
            title="=cmd|' /C calc'!A0 Log4j RCE ghp_1234567890abcdef1234567890abcdef1234",
            original_severity=Severity.CRITICAL,
            tier="deprioritized",
            mapped_node_key="component:orders-service",
            mapped_node_name="Orders Service",
            mapping_status="auto_mapped",
            linked_threat_key=None,
            re_review_required=False,
            architectural_context=True,
            explanation="Verified JNDI lookup disablement blocks CWE-502.",
            cwes=["CWE-502"],
            cves=["CVE-2021-44228"],
            tools=["trivy", "cyclonedx"],
            factors={
                "reachability": {"value": "unreachable", "evidence": ["orders:dead_code"]},
                "verified_controls": [
                    {
                        "control_key": "C-LOG4J-NO-LOOKUP",
                        "attack_class": "CWE-502",
                        "effectiveness": "blocks",
                    }
                ],
                "known_exploitation": {"kev": True, "max_epss": 0.97},
            },
            decisions=[
                VulnDecisionDTO(
                    id=uuid.UUID("01900000-0000-7000-8000-000000002001"),
                    assessment_id=uuid.UUID("01900000-0000-7000-8000-000000003001"),
                    action="downgrade_approved",
                    target_tier="deprioritized",
                    reason="Verified config disables lookup",
                    evidence_ids=["C-LOG4J-NO-LOOKUP"],
                    signed_off_by=uuid.UUID("01900000-0000-7000-8000-000000000099"),
                    expires_at=dt.date(2026, 6, 1),
                    re_review_on_snapshot_change=True,
                    created_at=now,
                )
            ],
            findings=[
                VulnFindingDTO(
                    id=uuid.UUID("01900000-0000-7000-8000-000000004001"),
                    import_id=uuid.UUID("01900000-0000-7000-8000-000000005001"),
                    group_id=gid1,
                    tool="trivy",
                    rule_id="CVE-2021-44228",
                    cwe=["CWE-502"],
                    title="Log4j2 JNDI RCE",
                    description="Log4j",
                    severity=Severity.CRITICAL,
                    location={
                        "package": "log4j-core",
                        "version": "2.14.1",
                        "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                        "file": "pom.xml",
                    },
                    evidence={"kind": "trivy_vuln", "ref": "pom.xml"},
                    fingerprint="fp-log4j",
                )
            ],
        ),
        # Active exploitable dependency CVE
        VulnExportGroupInput(
            id=gid2,
            root_cause_key="pkg:cve-2023-99999|jackson-databind|2.13.3",
            title="Jackson Databind Deserialization",
            original_severity=Severity.HIGH,
            tier="act_now",
            mapped_node_key="component:orders-service",
            mapped_node_name="Orders Service",
            mapping_status="manual",
            linked_threat_key=None,
            re_review_required=False,
            architectural_context=True,
            explanation="CISA KEV confirmed exploitability.",
            cwes=["CWE-502"],
            cves=["CVE-2023-99999"],
            tools=["cyclonedx"],
            factors={
                "reachability": {"value": "reachable", "evidence": ["dataflow:api"]},
                "verified_controls": [],
                "known_exploitation": {"kev": True, "max_epss": 0.91},
            },
            decisions=[],
            findings=[
                VulnFindingDTO(
                    id=gid2,
                    import_id=uuid.UUID("01900000-0000-7000-8000-000000005001"),
                    group_id=gid2,
                    tool="cyclonedx",
                    rule_id="CVE-2023-99999",
                    cwe=["CWE-502"],
                    title="Jackson CVE",
                    description="",
                    severity=Severity.HIGH,
                    location={
                        "package": "jackson-databind",
                        "version": "2.13.3",
                        "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.3",
                    },
                    evidence={"kind": "sbom", "ref": "pom.xml"},
                    fingerprint="fp-jackson",
                )
            ],
        ),
        # Mapped SAST SQLi covering threat 1 (threat 2 stays uncovered for feedback!)
        VulnExportGroupInput(
            id=gid3,
            root_cause_key="code:CWE-89|src/orders/OrderRepo.java|88",
            title="SQL injection in OrderRepo",
            original_severity=Severity.CRITICAL,
            tier="act_now",
            mapped_node_key="component:orders-service",
            mapped_node_name="Orders Service",
            mapping_status="auto_mapped",
            linked_threat_key="component:orders-service|CWE-89|network",
            re_review_required=True,
            architectural_context=True,
            explanation="Original severity critical stays act_now.",
            cwes=["CWE-89"],
            cves=[],
            tools=["semgrep"],
            factors={
                "reachability": {
                    "value": "reachable",
                    "evidence": ["src/orders/OrderRepo.java:88"],
                },
                "verified_controls": [],
                "known_exploitation": {"kev": False, "max_epss": None},
            },
            decisions=[],
            findings=[
                VulnFindingDTO(
                    id=gid3,
                    import_id=uuid.UUID("01900000-0000-7000-8000-000000005001"),
                    group_id=gid3,
                    tool="semgrep",
                    rule_id="java.sqli",
                    cwe=["CWE-89"],
                    title="SQL injection in OrderRepo",
                    description="Concatenated query",
                    severity=Severity.CRITICAL,
                    location={"file": "src/orders/OrderRepo.java", "start_line": 88},
                    evidence={"kind": "sarif_result", "ref": "src/orders/OrderRepo.java:88"},
                    fingerprint="fp-sqli",
                )
            ],
        ),
    ]


def test_FR_X_12_vex_openvex_and_cyclonedx_validate_and_emit_not_affected() -> None:
    snap = _sample_snapshot()
    groups = _sample_groups()

    ovex = render_vuln_export(fmt="vex_openvex", snapshot=snap, groups=groups)
    ovex_doc = json.loads(ovex.content.decode("utf-8"))
    validate_openvex_document(ovex_doc)
    assert ovex_doc["@context"].startswith("https://openvex.dev/ns/v0.2.0")
    stmts = ovex_doc["statements"]
    by_vuln = {s["vulnerability"]["name"]: s for s in stmts}
    assert by_vuln["CVE-2021-44228"]["status"] == "not_affected"
    assert by_vuln["CVE-2021-44228"]["justification"] == "vulnerable_code_not_in_execute_path"
    assert by_vuln["CVE-2023-99999"]["status"] == "affected"
    assert "ghp_123456" not in ovex.content.decode("utf-8")

    cdx = render_vuln_export(fmt="vex_cyclonedx", snapshot=snap, groups=groups)
    cdx_doc = json.loads(cdx.content.decode("utf-8"))
    validate_cyclonedx_vex_document(cdx_doc)
    assert cdx_doc["bomFormat"] == "CycloneDX"
    assert cdx_doc["specVersion"] == "1.5"
    vulns_by_id = {v["id"]: v for v in cdx_doc["vulnerabilities"]}
    assert vulns_by_id["CVE-2021-44228"]["analysis"]["state"] == "not_affected"
    assert vulns_by_id["CVE-2023-99999"]["analysis"]["state"] == "exploitable"


def test_FR_X_13_csv_json_sarif_report_and_feedback_exports() -> None:
    snap = _sample_snapshot()
    groups = _sample_groups()

    # CSV: formula-safe, redacted, includes tier beside original_severity
    csv_exp = render_vuln_export(fmt="csv", snapshot=snap, groups=groups)
    csv_text = csv_exp.content.decode("utf-8")
    assert "ghp_123456" not in csv_text
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == 3
    assert rows[0]["title"].startswith("'=")
    tiers_by_key = {r["root_cause_key"]: (r["tier"], r["original_severity"]) for r in rows}
    assert tiers_by_key["pkg:cve-2021-44228|log4j-core|2.14.1"] == ("deprioritized", "critical")

    # JSON
    json_exp = render_vuln_export(fmt="json", snapshot=snap, groups=groups)
    jdoc = json.loads(json_exp.content.decode("utf-8"))
    assert jdoc["total_groups"] == 3
    assert jdoc["by_tier"]["act_now"] == 2

    # SARIF with context properties
    sarif_exp = render_vuln_export(fmt="sarif", snapshot=snap, groups=groups)
    sdoc = json.loads(sarif_exp.content.decode("utf-8"))
    assert sdoc["version"] == "2.1.0"
    res_props = [r["properties"]["tmp"] for r in sdoc["runs"][0]["results"]]
    assert any(
        p["tier"] == "act_now"
        and p["originalSeverity"] == "critical"
        and p["linkedThreatKey"] == "component:orders-service|CWE-89|network"
        and p["reReviewRequired"] is True
        for p in res_props
    )

    # Management report (Markdown)
    rep_exp = render_vuln_export(fmt="report", snapshot=snap, groups=groups)
    rep_md = rep_exp.content.decode("utf-8")
    assert "Management Report" in rep_md
    assert "deprioritized" in rep_md
    assert "act_now" in rep_md

    # Model feedback report (confirmed exploits + threats with no scanner coverage)
    fb_exp = render_vuln_export(fmt="feedback", snapshot=snap, groups=groups)
    fb_doc = json.loads(fb_exp.content.decode("utf-8"))
    assert any(
        item["root_cause_key"].startswith("pkg:cve-2023-99999")
        for item in fb_doc["confirmed_exploits"]
    )
    uncovered_keys = [t["threat_key"] for t in fb_doc["threats_with_no_scanner_coverage"]]
    assert "component:orders-service|CWE-287|network" in uncovered_keys
    assert "component:orders-service|CWE-89|network" not in uncovered_keys

    with pytest.raises(ValidationError):
        render_vuln_export(fmt="unknown_fmt", snapshot=snap, groups=groups)


def test_FR_X_14_no_model_or_core_package_imports_from_tmp_vuln() -> None:
    """Verify FR-X-14: model/core/pipeline packages never import from tmp.vuln."""
    forbidden_roots = ("core", "ingestion", "engine", "verification", "review", "outputs", "estate")
    offenders: list[str] = []
    for sub in forbidden_roots:
        sub_dir = SRC_ROOT / sub
        if not sub_dir.exists():
            continue
        for py_file in sub_dir.rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "tmp.vuln" or alias.name.startswith("tmp.vuln."):
                            offenders.append(f"{py_file}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod == "tmp.vuln" or mod.startswith("tmp.vuln."):
                        offenders.append(f"{py_file}: from {mod} import ...")
    assert offenders == [], f"FR-X-14 violation(s): {offenders}"
