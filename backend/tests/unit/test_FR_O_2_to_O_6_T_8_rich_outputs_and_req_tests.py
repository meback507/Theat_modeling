"""Step 24 TDD unit tests: OTM, DFD (Mermaid/SVG/draw.io), SARIF, Reports, and Req/Test cases.

Requirements: FR-O-2, FR-O-3, FR-O-4, FR-O-5, FR-O-6, FR-O-9, FR-T-8.
Accept checks (11-BUILD-PLAN.md Step 24):
- OTM round-trip preserves provenance in `attributes.tmp`.
- DFD exports generate valid Mermaid, SVG, and draw.io diagrams.
- Reports (PDF, DOCX, Markdown) explicitly state unconfirmed model status and not-assessed layers.
- SARIF 2.1.0 embeds rules, locations, suppressions, and FR-O-9 metadata.
- Test cases (`P-REQ-TESTS`) export grouped by test kind; standard_refs constrained to KB items.
"""

from __future__ import annotations

import io
import json
import uuid
import zipfile

import defusedxml.ElementTree as DefusedET
import yaml

from tmp.core.common.config import LLMJobClassConfig, LLMSettings, load_settings
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.enums import Layer, Severity, ThreatState, VerificationState
from tmp.ingestion.artifacts.documents import extract_document_passages
from tmp.ingestion.artifacts.drawio import parse_drawio_xml
from tmp.ingestion.artifacts.mermaid import parse_mermaid_diagram
from tmp.ingestion.artifacts.otm_parser import parse_otm_document
from tmp.outputs.dfd import (
    DfdEdgeInput,
    DfdGraphInput,
    DfdNodeInput,
    render_drawio_dfd,
    render_mermaid_dfd,
    render_svg_dfd,
)
from tmp.outputs.exporters import ExportBundleMetadata, ExportThreatRow, render_export_bytes
from tmp.outputs.otm import OtmGraphInput, OtmThreatInput, render_otm_export
from tmp.outputs.reports import (
    AssumptionSummaryRow,
    CoverageLayerEntry,
    ReportBundle,
    build_deterministic_report_summary,
    render_docx_report,
    render_pdf_report,
    render_rich_markdown_report,
)
from tmp.outputs.req_tests import (
    ReqTestThreatInput,
    filter_valid_standard_refs,
    generate_req_tests_with_gateway,
    render_test_case_zip_export,
)


def _sample_meta(*, unconfirmed: bool = True) -> ExportBundleMetadata:
    return ExportBundleMetadata(
        project_id=uuid.UUID("01930000-0000-7000-8000-000000000001"),
        project_name="Payments Gateway",
        version_id=uuid.UUID("01930000-0000-7000-8000-000000000002"),
        version_label="v2-draft",
        run_id=uuid.UUID("01930000-0000-7000-8000-000000000003"),
        is_confirmed=not unconfirmed,
        unconfirmed_model=unconfirmed,
        completeness_score=0.45,
        assessed_layers=2,
        total_layers=9,
        min_confidence=0.65,
        avg_confidence=0.80,
        max_confidence=0.95,
        verified_count=1,
        plausible_count=1,
        needs_info_count=0,
    )


def _sample_dfd_graph() -> DfdGraphInput:
    tz_id = uuid.UUID("01930000-0000-7000-8000-000000000101")
    actor_id = uuid.UUID("01930000-0000-7000-8000-000000000102")
    api_id = uuid.UUID("01930000-0000-7000-8000-000000000103")
    db_id = uuid.UUID("01930000-0000-7000-8000-000000000104")
    asset_id = uuid.UUID("01930000-0000-7000-8000-000000000105")
    return DfdGraphInput(
        nodes=[
            DfdNodeInput(
                id=tz_id,
                stable_key="trust_boundary:app-zone",
                node_type="trust_boundary",
                name="App Zone",
                layer=Layer.DEPLOYMENT_ENV,
                content_hash="h-tz-1",
                evidence_refs=["diagram:arch.mmd#app-zone"],
            ),
            DfdNodeInput(
                id=actor_id,
                stable_key="actor:customer",
                node_type="actor",
                name="Customer",
                layer=Layer.IDENTITY_ACCESS,
                content_hash="h-act-1",
                evidence_refs=["diagram:arch.mmd#customer"],
            ),
            DfdNodeInput(
                id=api_id,
                stable_key="app.http_endpoint:POST /pay",
                node_type="app.http_endpoint",
                name="POST /pay",
                parent_node_id=tz_id,
                layer=Layer.APIS_INTEGRATIONS,
                content_hash="h-api-1",
                threat_count=1,
                evidence_refs=["file:src/pay.py:10-28"],
                facts=[{"key": "authn.required", "value": False, "status": "confirmed"}],
            ),
            DfdNodeInput(
                id=db_id,
                stable_key="datastore:orders_db",
                node_type="datastore",
                name="Orders DB",
                parent_node_id=tz_id,
                layer=Layer.DATA,
                content_hash="h-db-1",
                evidence_refs=["diagram:arch.mmd#orders_db"],
            ),
            DfdNodeInput(
                id=asset_id,
                stable_key="data_asset:card_records",
                node_type="data_asset",
                name="Card Records",
                layer=Layer.DATA,
                content_hash="h-asset-1",
                evidence_refs=["document:design.md:1-5"],
                facts=[{"key": "data.classes", "value": ["pci"], "status": "confirmed"}],
            ),
        ],
        edges=[
            DfdEdgeInput(
                stable_key="data_flow:actor:customer->app.http_endpoint:POST /pay",
                edge_type="data_flow",
                src_stable_key="actor:customer",
                dst_stable_key="app.http_endpoint:POST /pay",
                attrs={"protocol": "HTTPS", "encrypted": True},
                content_hash="e-cust-api",
                evidence_refs=["diagram:arch.mmd#flow1"],
            ),
            DfdEdgeInput(
                stable_key="data_flow:app.http_endpoint:POST /pay->datastore:orders_db",
                edge_type="data_flow",
                src_stable_key="app.http_endpoint:POST /pay",
                dst_stable_key="datastore:orders_db",
                attrs={"protocol": "SQL", "encrypted": False},
                content_hash="e-api-db",
                evidence_refs=["file:src/pay.py:20-25"],
            ),
        ],
    )


def _sample_threat_rows() -> list[ExportThreatRow]:
    return [
        ExportThreatRow(
            threat_key="tk-sql-pay",
            title="SQL injection on POST /pay",
            scenario="Unsanitized order_id flows into SQL query in src/pay.py.",
            layer=Layer.DESIGN_CODE,
            state=ThreatState.VERIFIED,
            verification=VerificationState.VERIFIED,
            confidence=0.90,
            risk_score=16.0,
            risk_level=Severity.HIGH,
            residual_risk=Severity.HIGH,
            unconfirmed_model=True,
            controls=["MIT-SQL-PARAM:absent"],
            tags=["CWE:CWE-89", "STRIDE:T"],
            evidence_refs=["file:src/pay.py:20-25"],
        ),
        ExportThreatRow(
            threat_key="tk-info-log",
            title="Accepted debug log header exposure",
            scenario="Diagnostic header logged with ghp_1234567890abcdef1234567890abcdef1234",
            layer=Layer.OPERATIONS,
            state=ThreatState.RISK_ACCEPTED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.75,
            risk_score=4.0,
            risk_level=Severity.LOW,
            residual_risk=Severity.LOW,
            unconfirmed_model=True,
            controls=["MIT-LOG-REDACT:absent"],
            tags=["CWE:CWE-532"],
            evidence_refs=["file:src/mw.py:4-8"],
        ),
    ]


def test_FR_O_2_otm_round_trip_preserves_provenance_in_attributes_tmp() -> None:
    """FR-O-2: Exported OTM parses cleanly via parse_otm_document and retains attributes.tmp."""
    meta = _sample_meta(unconfirmed=False)
    graph = _sample_dfd_graph()
    rows = _sample_threat_rows()
    otm_in = OtmGraphInput(
        meta=meta, graph=graph, threats=[OtmThreatInput.from_row(r) for r in rows]
    )

    raw_bytes, media_type, ext = render_otm_export(otm_in)
    assert "yaml" in media_type
    assert ext == "otm"
    text = raw_bytes.decode("utf-8")
    parsed_yaml = yaml.safe_load(text)
    assert parsed_yaml["otmVersion"] == "0.2.0"
    assert parsed_yaml["project"]["attributes"]["tmp"]["model_version_id"] == str(meta.version_id)
    assert "ghp_" not in text

    # Round-trip back into canonical ingestion model via Step 21 parser
    roundtrip = parse_otm_document(filename="exported.otm", content=text)
    assert not roundtrip.unresolved
    by_name = {n.name: n for n in roundtrip.nodes}
    assert "App Zone" in by_name
    assert by_name["App Zone"].node_type == "trust_boundary"
    assert by_name["App Zone"].attrs["tmp_provenance"]["stable_key"] == "trust_boundary:app-zone"
    assert "POST /pay" in by_name
    assert by_name["POST /pay"].attrs["tmp_provenance"]["content_hash"] == "h-api-1"
    assert (
        by_name["Card Records"].attrs["tmp_provenance"]["stable_key"] == "data_asset:card_records"
    )

    flow_edges = [e for e in roundtrip.edges if e.edge_type == "data_flow"]
    assert len(flow_edges) == 2
    assert any(
        e.attrs.get("tmp_provenance", {}).get("content_hash") == "e-cust-api" for e in flow_edges
    )


def test_FR_O_3_dfd_exports_mermaid_svg_and_drawio() -> None:
    """FR-O-3: DFD exports render valid Mermaid, SVG, and draw.io representations."""
    meta = _sample_meta(unconfirmed=True)
    graph = _sample_dfd_graph()

    mmd_bytes, mmd_media, mmd_ext = render_mermaid_dfd(meta=meta, graph=graph)
    assert "mermaid" in mmd_media
    assert mmd_ext == "mmd"
    mmd_text = mmd_bytes.decode("utf-8")
    assert "flowchart" in mmd_text
    assert "UNCONFIRMED MODEL" in mmd_text
    mmd_roundtrip = parse_mermaid_diagram(filename="dfd.mmd", content=mmd_text)
    assert not mmd_roundtrip.unresolved
    assert any(n.name == "Orders DB" for n in mmd_roundtrip.nodes)

    svg_bytes, svg_media, svg_ext = render_svg_dfd(meta=meta, graph=graph)
    assert svg_media == "image/svg+xml; charset=utf-8"
    assert svg_ext == "svg"
    svg_text = svg_bytes.decode("utf-8")
    assert "<script" not in svg_text.lower()
    assert "UNCONFIRMED MODEL" in svg_text
    svg_root = DefusedET.fromstring(svg_text)
    assert svg_root.tag.endswith("svg")

    dio_bytes, dio_media, dio_ext = render_drawio_dfd(meta=meta, graph=graph)
    assert dio_media == "application/xml; charset=utf-8"
    assert dio_ext == "drawio"
    dio_roundtrip = parse_drawio_xml(filename="dfd.drawio", content=dio_bytes.decode("utf-8"))
    assert not dio_roundtrip.unresolved
    assert any(n.name == "Orders DB" and n.node_type == "datastore" for n in dio_roundtrip.nodes)


def test_FR_O_5_FR_O_9_sarif_export_embeds_metadata_locations_and_suppressions() -> None:
    """FR-O-5 & FR-O-9: SARIF output carries rules, artifact locations, suppressions, & metadata."""
    meta = _sample_meta(unconfirmed=True)
    rows = _sample_threat_rows()

    raw_bytes, media_type, ext = render_export_bytes(fmt="sarif", meta=meta, rows=rows)
    assert media_type == "application/sarif+json"
    assert ext == "sarif"
    doc = json.loads(raw_bytes.decode("utf-8"))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    tmp_meta = run["properties"]["tmp"]
    assert tmp_meta["model_version_id"] == str(meta.version_id)
    assert tmp_meta["run_id"] == str(meta.run_id)
    assert tmp_meta["unconfirmed_model"] is True
    assert "ghp_" not in json.dumps(doc)

    results_by_key = {r["properties"]["threat_key"]: r for r in run["results"]}
    assert results_by_key["tk-sql-pay"]["level"] == "error"
    loc = results_by_key["tk-sql-pay"]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "src/pay.py"
    assert loc["region"]["startLine"] == 20
    assert results_by_key["tk-info-log"]["suppressions"]


def test_FR_O_4_reports_pdf_docx_markdown_cover_unconfirmed_and_evidence() -> None:
    """FR-O-4: PDF, DOCX, and Markdown state unconfirmed status, not-assessed layers, & evidence."""
    meta = _sample_meta(unconfirmed=True)
    rows = _sample_threat_rows()
    cov_layers = [
        CoverageLayerEntry(
            layer=layer,
            status="covered"
            if layer in {Layer.DESIGN_CODE, Layer.APIS_INTEGRATIONS}
            else "not_assessed",
            threat_count=1 if layer == Layer.DESIGN_CODE else 0,
            evidence_count=3 if layer in {Layer.DESIGN_CODE, Layer.APIS_INTEGRATIONS} else 0,
        )
        for layer in Layer
    ]
    assumptions = [
        AssumptionSummaryRow(
            text="Internal mesh mTLS assumed absent between POST /pay and Orders DB.",
            status="proposed",
            fact_key="transport.encrypted",
        )
    ]
    bundle = ReportBundle(
        meta=meta,
        summary=build_deterministic_report_summary(
            meta=meta,
            rows=rows,
            coverage_layers=cov_layers,
            assumptions=assumptions,
        ),
        coverage_layers=cov_layers,
        assumptions=assumptions,
        threats=rows,
    )

    md_bytes, md_media, md_ext = render_rich_markdown_report(bundle)
    assert md_media == "text/markdown; charset=utf-8"
    assert md_ext == "md"
    md_text = md_bytes.decode("utf-8")
    assert "UNCONFIRMED MODEL" in md_text
    assert "not assessed" in md_text.lower()
    assert Layer.DEPLOYMENT_ENV.value in md_text
    assert "file:src/pay.py:20-25" in md_text
    assert "Internal mesh mTLS assumed absent" in md_text
    assert "ghp_" not in md_text

    docx_bytes, docx_media, docx_ext = render_docx_report(bundle)
    assert "wordprocessingml" in docx_media
    assert docx_ext == "docx"
    docx_passages = extract_document_passages(filename="report.docx", content=docx_bytes)
    docx_full = "\n".join(p.text for p in docx_passages)
    assert "UNCONFIRMED MODEL" in docx_full
    assert "not assessed" in docx_full.lower()
    assert "file:src/pay.py:20-25" in docx_full
    assert "ghp_" not in docx_full

    pdf_bytes, pdf_media, pdf_ext = render_pdf_report(bundle)
    assert pdf_media == "application/pdf"
    assert pdf_ext == "pdf"
    assert pdf_bytes.startswith(b"%PDF-1.")
    assert b"%%EOF" in pdf_bytes[-64:]
    pdf_passages = extract_document_passages(filename="report.pdf", content=pdf_bytes)
    pdf_full = "\n".join(p.text for p in pdf_passages)
    assert "UNCONFIRMED MODEL" in pdf_full
    assert "not assessed" in pdf_full.lower()
    assert "file:src/pay.py:20-25" in pdf_full
    assert "ghp_" not in pdf_full


def test_FR_T_8_FR_O_6_req_tests_generation_and_grouped_export() -> None:
    """FR-T-8 & FR-O-6: Validated P-REQ-TESTS standard_refs and ZIP files grouped by test kind."""

    class _ReqTestsProvider:
        def complete(self, request: ProviderRequest) -> ProviderResponse:
            _ = request
            return ProviderResponse(
                content=json.dumps(
                    {
                        "requirements": [
                            {
                                "title": "Enforce strict object ownership check",
                                "body": "Verify authenticated principal owns target account.",
                                "standard_ref": "ASVS 4.2.1",
                            },
                            {
                                "title": "Invented requirement with fake standard",
                                "body": "Should strip invalid standard_ref.",
                                "standard_ref": "FAKE-STD-999",
                            },
                        ],
                        "tests": [
                            {
                                "kind": "authorization",
                                "title": "Cross-tenant IDOR negative test",
                                "steps": ["Authenticate as user B", "Request resource owned by A"],
                                "expected": "HTTP 403 or 404 without data leak",
                                "spec": {
                                    "endpoint": "GET /orders/{id}",
                                    "expect_status": [403, 404],
                                },
                            },
                            {
                                "kind": "zap_context",
                                "title": "ZAP authentication context",
                                "steps": ["Load context into OWASP ZAP active scan"],
                                "expected": "Authenticated active SQLi/BOLA probes execute",
                                "spec": {"target": "https://app.internal", "include": ["/pay"]},
                            },
                            {
                                "kind": "semgrep_rule",
                                "title": "Semgrep SQL concat rule",
                                "steps": ["Run semgrep --config on src/"],
                                "expected": "Zero findings after parameterization",
                                "spec": {
                                    "rule_id": "tmp-sqli-pay",
                                    "pattern": "cursor.execute($Q)",
                                },
                            },
                        ],
                    }
                ),
                tokens_in=120,
                tokens_out=90,
            )

    assert filter_valid_standard_refs("ASVS 4.2.1", allowed_refs={"ASVS 4.2.1"}) == "ASVS 4.2.1"
    assert filter_valid_standard_refs("FAKE-STD-999", allowed_refs={"ASVS 4.2.1"}) is None

    base = load_settings()
    settings = base.model_copy(
        update={
            "llm": LLMSettings(
                redaction_required=True,
                providers=[{"name": "primary", "kind": "openai_compatible"}],
                job_classes={
                    "reasoning": LLMJobClassConfig(
                        provider="primary", model="eval-model", max_tokens=2000, temperature=0.0
                    )
                },
            )
        }
    )
    gw = LLMGateway(settings=settings, provider=_ReqTestsProvider())
    th = ReqTestThreatInput(
        threat_id=uuid.uuid4(),
        threat_key="tk-sql-pay",
        title="SQL injection on POST /pay",
        scenario="Unsanitized query string in pay.py",
        weakness_class="CWE-89",
        layer=Layer.DESIGN_CODE,
        target_refs=["app.http_endpoint:POST /pay"],
        controls=["MIT-SQL-PARAM"],
        evidence_refs=["file:src/pay.py:20-25"],
    )
    gen = generate_req_tests_with_gateway(
        threat=th,
        mitigation_items=[
            {"id": "MIT-SQL-PARAM", "title": "Parameterized Queries", "standard_ref": "ASVS 5.3.4"},
            {"id": "MIT-AUTHZ-OBJ", "title": "Object Ownership", "standard_ref": "ASVS 4.2.1"},
        ],
        gateway=gw,
    )
    std_refs = [r.standard_ref for r in gen.requirements]
    assert "ASVS 4.2.1" in std_refs
    assert "FAKE-STD-999" not in std_refs

    zip_bytes, media_type, ext = render_test_case_zip_export(
        meta=_sample_meta(unconfirmed=True),
        threat_key_by_id={th.threat_id: th.threat_key},
        test_cases=[(th.threat_id, tc.kind, tc.title, tc.spec) for tc in gen.test_cases],
    )
    assert media_type == "application/zip"
    assert ext == "zip"
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        names = set(zf.namelist())
        assert "manifest.json" in names
        assert any(n.startswith("authorization/") for n in names)
        assert any(n.startswith("zap_context/") for n in names)
        assert any(n.startswith("semgrep_rule/") for n in names)
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest["model_version_id"] == str(_sample_meta().version_id)
        assert manifest["unconfirmed_model"] is True
