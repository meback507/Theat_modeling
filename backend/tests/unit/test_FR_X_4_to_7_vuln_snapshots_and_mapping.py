"""Step 28 unit tests: snapshot freezing, OTM import, deterministic + P-VULN-MAP mapping.

Requirements: FR-X-4, FR-X-5, FR-X-6, FR-X-7.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest

from tmp.core.common.config import AppSettings, LLMJobClassConfig, LLMSettings, load_settings
from tmp.core.common.exceptions import ValidationError
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.enums import Severity
from tmp.vuln.mapper import SnapshotNodeCandidate, extract_snapshot_nodes, resolve_group_mapping
from tmp.vuln.models import NormalizedFinding
from tmp.vuln.snapshots import build_none_snapshot, compute_snapshot_hash, parse_otm_snapshot


class _FakeMapProvider:
    def __init__(self, payloads: list[dict[str, Any]]) -> None:
        self._payloads = list(payloads)
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        if not self._payloads:
            raise RuntimeError("No scripted response left")
        return ProviderResponse(
            content=json.dumps(self._payloads.pop(0)),
            tokens_in=80,
            tokens_out=30,
        )


def _gateway(payloads: list[dict[str, Any]]) -> tuple[LLMGateway, _FakeMapProvider]:
    base = load_settings()
    jc = LLMJobClassConfig(provider="primary", model="eval-model", max_tokens=1000, temperature=0.0)
    cfg: AppSettings = base.model_copy(
        update={
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                providers=[
                    {"name": "primary", "kind": "openai_compatible", "api_base": "http://x"}
                ],
                job_classes={"extraction": jc},
            )
        }
    )
    prov = _FakeMapProvider(payloads)
    return LLMGateway(settings=cfg, provider=prov), prov


def _sample_frozen_otm() -> dict[str, Any]:
    return {
        "otmVersion": "0.2.0",
        "project": {"id": str(uuid.uuid4()), "name": "checkout"},
        "trustZones": [{"id": "tz_app", "name": "App Zone"}],
        "components": [
            {
                "id": "orders-service",
                "name": "Orders Service",
                "type": "component",
                "parent": {"trustZone": "tz_app"},
                "attributes": {
                    "tmp": {
                        "node_id": "018f0000-0000-7000-8000-000000001001",
                        "stable_key": "component:orders-service",
                        "node_type": "component",
                        "layer": "design_code",
                        "file_paths": ["src/orders/OrderRepo.java", "pom.xml"],
                        "packages": ["log4j-core", "spring-web"],
                        "resources": [],
                        "urls": [],
                    }
                },
            },
            {
                "id": "search-ep",
                "name": "GET /search",
                "type": "api",
                "parent": {"trustZone": "tz_app"},
                "attributes": {
                    "tmp": {
                        "node_id": "018f0000-0000-7000-8000-000000001002",
                        "stable_key": "app.http_endpoint:GET /search",
                        "node_type": "app.http_endpoint",
                        "layer": "apis_integrations",
                        "file_paths": ["src/web/SearchController.java"],
                        "packages": ["jackson-databind"],
                        "resources": [],
                        "urls": ["GET /search", "GET /orders/{id}"],
                    }
                },
            },
            {
                "id": "s3-uploads",
                "name": "uploads-bucket",
                "type": "datastore",
                "parent": {"trustZone": "tz_app"},
                "attributes": {
                    "tmp": {
                        "node_id": "018f0000-0000-7000-8000-000000001003",
                        "stable_key": "env_item:aws_s3_bucket.uploads",
                        "node_type": "env_item",
                        "layer": "deployment_env",
                        "file_paths": ["infra/main.tf"],
                        "packages": [],
                        "resources": ["aws_s3_bucket.uploads"],
                        "urls": [],
                    }
                },
            },
            {
                "id": "billing-service",
                "name": "Billing Service",
                "type": "component",
                "parent": {"trustZone": "tz_app"},
                "attributes": {
                    "tmp": {
                        "node_id": "018f0000-0000-7000-8000-000000001004",
                        "stable_key": "component:billing-service",
                        "node_type": "component",
                        "layer": "design_code",
                        "file_paths": ["src/billing/BillingRepo.java"],
                        "packages": ["jackson-databind"],
                        "resources": [],
                        "urls": [],
                    }
                },
            },
        ],
        "dataflows": [],
        "assets": [],
        "threats": [],
    }


def test_FR_X_4_X_5_otm_and_none_snapshot_builders() -> None:
    """FR-X-4, FR-X-5: Valid OTM YAML freezes with canonical hash; none mode returns empty."""
    otm_yaml = (
        "otmVersion: '0.2.0'\n"
        "project:\n"
        "  id: checkout\n"
        "  name: Checkout\n"
        "components:\n"
        "  - id: svc-api\n"
        "    name: API Service\n"
        "    type: component\n"
    )
    snap_id = uuid.uuid4()
    otm_doc, content_hash = parse_otm_snapshot(
        snapshot_id=snap_id,
        filename="arch.otm.yaml",
        content=otm_yaml.encode("utf-8"),
    )
    assert len(content_hash) == 64
    assert content_hash == compute_snapshot_hash(otm_doc)
    nodes = extract_snapshot_nodes(otm_doc)
    assert len(nodes) == 1
    assert nodes[0].stable_key == "svc-api"
    assert isinstance(nodes[0].node_id, uuid.UUID)

    none_doc, none_hash = build_none_snapshot(project_id=None)
    assert none_doc["mode"] == "none"
    assert len(none_hash) == 64
    assert extract_snapshot_nodes(none_doc) == []

    with pytest.raises(ValidationError):
        parse_otm_snapshot(snapshot_id=snap_id, filename="bad.otm", content=b"project: {}")


def test_FR_X_6_deterministic_mapping_rules_all_four_types_and_unmapped() -> None:
    """FR-X-6: File+line, URL->endpoint, package->component, resource->infra, and unmapped."""
    nodes = extract_snapshot_nodes(_sample_frozen_otm())

    code_finding = NormalizedFinding(
        tool="semgrep",
        source_format="sarif",
        rule_id="sqli",
        cwe=["CWE-89"],
        title="SQLi",
        description="SQLi",
        severity=Severity.CRITICAL,
        location={"file": "src/orders/OrderRepo.java", "line": 88},
        evidence={"kind": "scanner_sarif", "ref": "semgrep.sarif#0"},
    )
    m_code = resolve_group_mapping(finding=code_finding, candidates=nodes, gateway=None)
    assert m_code.mapping_status == "auto_mapped"
    assert m_code.mapped_node_key == "component:orders-service"
    assert m_code.mapping_confidence is not None and m_code.mapping_confidence >= 0.85

    url_finding = NormalizedFinding(
        tool="owasp_zap",
        source_format="zap_json",
        rule_id="40012",
        cwe=["CWE-79"],
        title="XSS",
        description="XSS",
        severity=Severity.HIGH,
        location={"url": "https://checkout.example.com/search?q=1", "method": "GET"},
        evidence={"kind": "zap_dast", "ref": "zap.json#0"},
    )
    m_url = resolve_group_mapping(finding=url_finding, candidates=nodes, gateway=None)
    assert m_url.mapping_status == "auto_mapped"
    assert m_url.mapped_node_key == "app.http_endpoint:GET /search"
    assert m_url.mapping_confidence is not None and m_url.mapping_confidence >= 0.9

    param_url_finding = NormalizedFinding(
        tool="owasp_zap",
        source_format="zap_json",
        rule_id="40018",
        cwe=["CWE-89"],
        title="IDOR / SQLi",
        description="IDOR",
        severity=Severity.HIGH,
        location={"url": "https://checkout.example.com/orders/42", "method": "GET"},
        evidence={"kind": "zap_dast", "ref": "zap.json#1"},
    )
    m_param_url = resolve_group_mapping(finding=param_url_finding, candidates=nodes, gateway=None)
    assert m_param_url.mapping_status == "auto_mapped"
    assert m_param_url.mapped_node_key == "app.http_endpoint:GET /search"

    pkg_finding = NormalizedFinding(
        tool="trivy",
        source_format="trivy",
        rule_id="CVE-2021-44228",
        cwe=["CWE-917"],
        title="Log4j2",
        description="Log4j2",
        severity=Severity.CRITICAL,
        location={"package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"},
        evidence={"kind": "trivy_vuln", "ref": "trivy.json#0"},
    )
    m_pkg = resolve_group_mapping(finding=pkg_finding, candidates=nodes, gateway=None)
    assert m_pkg.mapping_status == "auto_mapped"
    assert m_pkg.mapped_node_key == "component:orders-service"

    res_finding = NormalizedFinding(
        tool="trivy",
        source_format="trivy",
        rule_id="AVD-AWS-0086",
        cwe=[],
        title="S3 public ACL",
        description="S3 public ACL",
        severity=Severity.HIGH,
        location={"resource": "aws_s3_bucket.uploads", "file": "infra/main.tf", "line": 14},
        evidence={"kind": "trivy_misconfig", "ref": "trivy.json#1"},
    )
    m_res = resolve_group_mapping(finding=res_finding, candidates=nodes, gateway=None)
    assert m_res.mapping_status == "auto_mapped"
    assert m_res.mapped_node_key == "env_item:aws_s3_bucket.uploads"

    unmatched = NormalizedFinding(
        tool="semgrep",
        source_format="sarif",
        rule_id="py-eval",
        cwe=["CWE-94"],
        title="Eval",
        description="Eval",
        severity=Severity.HIGH,
        location={"file": "scripts/legacy/unknown_tool.py", "line": 10},
        evidence={"kind": "scanner_sarif", "ref": "semgrep.sarif#9"},
    )
    m_un = resolve_group_mapping(finding=unmatched, candidates=nodes, gateway=None)
    assert m_un.mapping_status == "unmapped"
    assert m_un.mapped_node_id is None


def test_FR_X_7_ambiguous_mapping_uses_p_vuln_map_and_rejects_hallucinations() -> None:
    """FR-X-7: Ambiguous jackson-databind hit uses P-VULN-MAP; invalid LLM key stays unmapped."""
    nodes = extract_snapshot_nodes(_sample_frozen_otm())
    ambig_pkg = NormalizedFinding(
        tool="trivy",
        source_format="trivy",
        rule_id="CVE-2022-42003",
        cwe=["CWE-502"],
        title="Jackson deserialization",
        description="Jackson",
        severity=Severity.HIGH,
        location={"package": "jackson-databind", "version": "2.13.3"},
        evidence={"kind": "trivy_vuln", "ref": "trivy.json#2"},
    )

    m_no_llm = resolve_group_mapping(finding=ambig_pkg, candidates=nodes, gateway=None)
    assert m_no_llm.mapping_status == "unmapped"

    gw_ok, prov_ok = _gateway(
        [
            {
                "node_stable_key": "component:billing-service",
                "confidence": 0.95,
                "rationale": "Billing service consumes batch JSON payloads via Jackson.",
            }
        ]
    )
    m_llm = resolve_group_mapping(finding=ambig_pkg, candidates=nodes, gateway=gw_ok)
    assert m_llm.mapping_status == "llm_mapped"
    assert m_llm.mapped_node_key == "component:billing-service"
    assert m_llm.mapping_confidence is not None and m_llm.mapping_confidence <= 0.80
    assert prov_ok.calls and prov_ok.calls[0].tools is None

    gw_bad, _ = _gateway(
        [
            {
                "node_stable_key": "component:nonexistent-node",
                "confidence": 0.9,
                "rationale": "Invented component.",
            }
        ]
    )
    m_hallucinated = resolve_group_mapping(finding=ambig_pkg, candidates=nodes, gateway=gw_bad)
    assert m_hallucinated.mapping_status == "unmapped"
    assert m_hallucinated.mapped_node_id is None
    _ = SnapshotNodeCandidate
