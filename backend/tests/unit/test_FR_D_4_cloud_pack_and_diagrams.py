"""Step 32 TDD unit tests: Cloud rule pack, Visio (.vsdx/.vdx), and Lucidchart parsers.

Requirements: FR-D-4, FR-K-2, FR-T-1, Cloud pack.
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

from tmp.core.common.exceptions import ValidationError
from tmp.core.kb.rules_loader import (
    compute_rule_pack_manifests,
    load_all_starter_rules,
    load_rule_test_cases,
)
from tmp.engine.evaluator import evaluate_rules_on_graph
from tmp.ingestion.artifacts import (
    detect_artifact_format,
    parse_artifact_bytes,
    parse_lucidchart_bytes,
    parse_visio_bytes,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
RULES_DIR = REPO_ROOT / "backend" / "rules"

EXPECTED_CLOUD_RULE_IDS = {
    "CLD-IAM-001",
    "CLD-STG-001",
    "CLD-NET-001",
    "CLD-K8S-001",
    "CLD-AUD-001",
}


def _make_vsdx_bytes(page_xml: str, *, extra_files: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="xml" ContentType="application/xml"/>'
        "</Types>"
    )
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<VisioDocument xmlns="http://schemas.microsoft.com/office/visio/2012/main"/>'
    )
    pages_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Pages xmlns="http://schemas.microsoft.com/office/visio/2012/main">'
        '<Page ID="0" Name="CloudArch"/>'
        "</Pages>"
    )
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("visio/document.xml", doc_xml)
        zf.writestr("visio/pages/pages.xml", pages_xml)
        zf.writestr("visio/pages/page1.xml", page_xml)
        for name, data in (extra_files or {}).items():
            zf.writestr(name, data)
    return buf.getvalue()


SAMPLE_VSDX_PAGE = """<?xml version="1.0" encoding="UTF-8"?>
<PageContents xmlns="http://schemas.microsoft.com/office/visio/2012/main">
  <Shapes>
    <Shape ID="tb-vpc" NameU="Container.VPC" Name="Prod VPC" Type="Group">
      <Section N="Property">
        <Row N="element_type"><Cell N="Value" V="trust_boundary"/></Row>
      </Section>
      <Text>Production VPC</Text>
      <Shapes>
        <Shape ID="comp-api" NameU="AWS.ECS.Service" Name="Orders API">
          <Section N="Property">
            <Row N="element_type"><Cell N="Value" V="component"/></Row>
          </Section>
          <Text>Orders API</Text>
        </Shape>
        <Shape ID="db-s3" NameU="AWS.S3.Bucket" Name="Orders Archive">
          <Section N="Property">
            <Row N="element_type"><Cell N="Value" V="datastore"/></Row>
          </Section>
          <Text>Orders Bucket</Text>
        </Shape>
      </Shapes>
    </Shape>
    <Shape ID="act-admin" NameU="User.Actor" Name="Cloud Admin">
      <Section N="Property">
        <Row N="element_type"><Cell N="Value" V="actor"/></Row>
      </Section>
      <Text>Cloud Operator</Text>
    </Shape>
    <Shape ID="unk-cloud" NameU="CustomVendor.Orbital" Name="Opaque Cloud Box">
      <Text>Mystery Node</Text>
    </Shape>
    <Shape ID="flow-1" NameU="Dynamic connector" Name="Admin HTTPS">
      <Text>HTTPS OIDC</Text>
    </Shape>
    <Shape ID="flow-2" NameU="Dynamic connector" Name="S3 PutObject">
      <Text>TLS 1.3 IAM</Text>
    </Shape>
  </Shapes>
  <Connects>
    <Connect FromSheet="flow-1" FromCell="BeginX" ToSheet="act-admin" ToCell="PinX"/>
    <Connect FromSheet="flow-1" FromCell="EndX" ToSheet="comp-api" ToCell="PinX"/>
    <Connect FromSheet="flow-2" FromCell="BeginX" ToSheet="comp-api" ToCell="PinX"/>
    <Connect FromSheet="flow-2" FromCell="EndX" ToSheet="db-s3" ToCell="PinX"/>
  </Connects>
</PageContents>
"""

SAMPLE_VDX_XML = """<?xml version="1.0" encoding="UTF-8"?>
<VisioDocument xmlns="http://schemas.microsoft.com/visio/2003/core">
  <Pages>
    <Page ID="0" Name="CloudVDX">
      <Shapes>
        <Shape ID="10" NameU="Actor" Name="Customer">
          <Text>Customer</Text>
        </Shape>
        <Shape ID="11" NameU="Component.Lambda" Name="Billing Lambda">
          <Text>Billing Lambda</Text>
        </Shape>
        <Shape ID="12" NameU="Connector" Name="Invoke">
          <Text>HTTPS JWT</Text>
        </Shape>
      </Shapes>
      <Connects>
        <Connect FromSheet="12" FromCell="BeginX" ToSheet="10"/>
        <Connect FromSheet="12" FromCell="EndX" ToSheet="11"/>
      </Connects>
    </Page>
  </Pages>
</VisioDocument>
"""

LUCID_JSON_FIXTURE = {
    "version": 1,
    "pages": [
        {
            "id": "page-1",
            "title": "Cloud Ingestion",
            "shapes": [
                {
                    "id": "sh-zone",
                    "class": "trust_boundary",
                    "text": "Private Cloud Subnet",
                },
                {
                    "id": "sh-svc",
                    "class": "service",
                    "containedBy": "sh-zone",
                    "text": "Ingest Worker",
                },
                {
                    "id": "sh-queue",
                    "class": "sqs",
                    "containedBy": "sh-zone",
                    "text": "Events SQS",
                },
                {
                    "id": "sh-mystery",
                    "class": "lucid_custom_glyph_99",
                    "text": "Opaque Telemetry",
                },
            ],
            "lines": [
                {
                    "id": "ln-1",
                    "endpoint1": {"shapeId": "sh-svc"},
                    "endpoint2": {"shapeId": "sh-queue"},
                    "text": "HTTPS IAM",
                }
            ],
        }
    ],
}

LUCID_CSV_FIXTURE = (
    "Id,Name,Shape Library,Page ID,Contained By,Line Source,Line Destination,Text Area 1\n"
    "1,Swimlane,Containers,1,,,,Cloud VPC\n"
    "2,Service,AWS Architecture,1,1,,,Billing API\n"
    "3,RDS,AWS Architecture,1,1,,,Billing Postgres\n"
    "4,CustomGlyph,Partner Kit,1,,,,Opaque Relay\n"
    "5,Line,Standard,1,,2,3,TLS 1.3 SQL\n"
)


def test_cloud_rule_pack_schema_and_all_test_cases_pass() -> None:
    """Cloud pack rules validate against rule.schema.json and pass unknown handling tests."""
    rules = load_all_starter_rules(RULES_DIR)
    by_id = {r.id: r for r in rules}
    assert EXPECTED_CLOUD_RULE_IDS <= set(by_id)

    cloud_rules = [by_id[rid] for rid in sorted(EXPECTED_CLOUD_RULE_IDS)]
    for rule in cloud_rules:
        assert rule.pack == "cloud"
        test_path = RULES_DIR / "cloud" / f"{rule.id}.test.yaml"
        assert test_path.is_file(), f"Missing cloud rule test file: {test_path}"
        suite = load_rule_test_cases(test_path)
        assert suite.cases
        assert any(case.covers_unknown for case in suite.cases)

        for case in suite.cases:
            candidates = evaluate_rules_on_graph(
                rules=[rule],
                nodes=case.nodes,
                edges=case.edges,
                facts=case.facts,
                project_id=case.project_id,
            )
            assert len(candidates) == case.expect_emitted, (
                f"{rule.id}/{case.name}: expected {case.expect_emitted}, got {len(candidates)}"
            )
            if case.expect_emitted > 0:
                assert candidates[0].mitigation_refs
                assert candidates[0].tags
                if case.expect_needs_info is not None:
                    assert candidates[0].needs_info is case.expect_needs_info

    manifests = compute_rule_pack_manifests(rules)
    assert any(p.id == "cloud" and p.rule_count >= 5 for p in manifests.packs)


def test_FR_D_4_visio_vsdx_and_vdx_parse_with_evidence_and_unresolved_shapes() -> None:
    """FR-D-4: .vsdx and .vdx parse shapes, containment, edges, and unresolved shapes safely."""
    vsdx_bytes = _make_vsdx_bytes(SAMPLE_VSDX_PAGE)
    res = parse_artifact_bytes(filename="cloud_arch.vsdx", content=vsdx_bytes, kind="diagram")
    assert res.format == "visio"

    by_id = {n.stable_identity: n for n in res.nodes}
    assert by_id["tb-vpc"].node_type == "trust_boundary"
    assert by_id["comp-api"].node_type == "component"
    assert by_id["comp-api"].parent_identity == "tb-vpc"
    assert by_id["db-s3"].node_type == "datastore"
    assert by_id["act-admin"].node_type == "actor"
    assert len(res.unresolved) == 1
    assert res.unresolved[0].element_id == "unk-cloud"
    assert "page1.xml#comp-api" in by_id["comp-api"].evidence.ref

    visio_flows = [e for e in res.edges if e.edge_type == "data_flow"]
    assert len(visio_flows) == 2
    assert any(e.src_identity == "act-admin" and e.dst_identity == "comp-api" for e in visio_flows)
    assert any(
        f.subject_kind == "edge" and f.key == "transport.encrypted" and f.value is True
        for f in res.facts
    )

    vdx_res = parse_visio_bytes(filename="legacy.vdx", content=SAMPLE_VDX_XML.encode("utf-8"))
    assert vdx_res.format == "visio"
    assert {n.stable_identity for n in vdx_res.nodes} >= {"10", "11"}
    assert len([e for e in vdx_res.edges if e.edge_type == "data_flow"]) == 1


def test_FR_D_4_visio_rejects_xxe_path_traversal_and_zip_bomb() -> None:
    """FR-D-4 / Rule 5: Reject XXE, zip-bomb compression ratios, and path traversal in Visio."""
    xxe_page = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        '<PageContents xmlns="http://schemas.microsoft.com/office/visio/2012/main">'
        "<Shapes/></PageContents>"
    )
    with pytest.raises(ValidationError):
        parse_visio_bytes(filename="xxe.vsdx", content=_make_vsdx_bytes(xxe_page))

    traversal = _make_vsdx_bytes(
        "<PageContents><Shapes/></PageContents>",
        extra_files={"../../etc/passwd": b"root:x:0:0"},
    )
    with pytest.raises(ValidationError):
        parse_visio_bytes(filename="traversal.vsdx", content=traversal)

    huge_zeros = b"<Shape ID='x' NameU='Component'/>" * 10000
    bomb = _make_vsdx_bytes(
        '<PageContents xmlns="http://schemas.microsoft.com/office/visio/2012/main">'
        + huge_zeros.decode("ascii")
        + "</PageContents>"
    )
    with pytest.raises(ValidationError):
        parse_visio_bytes(filename="bomb.vsdx", content=bomb, max_compression_ratio=10)


def test_FR_D_4_lucidchart_json_archive_and_csv_parse_cleanly() -> None:
    """FR-D-4: Lucidchart JSON, .lucid archive, and CSV exports normalize with evidence refs."""
    json_bytes = json.dumps(LUCID_JSON_FIXTURE).encode("utf-8")
    assert detect_artifact_format("arch.lucid.json", json_bytes.decode("utf-8")) == "lucidchart"

    res_json = parse_artifact_bytes(filename="arch.lucid.json", content=json_bytes, kind="diagram")
    assert res_json.format == "lucidchart"
    nodes_json = {n.stable_identity: n for n in res_json.nodes}
    assert nodes_json["sh-zone"].node_type == "trust_boundary"
    assert nodes_json["sh-svc"].node_type == "component"
    assert nodes_json["sh-svc"].parent_identity == "sh-zone"
    assert nodes_json["sh-queue"].node_type == "queue"
    assert len(res_json.unresolved) == 1
    assert res_json.unresolved[0].element_id == "sh-mystery"
    json_flows = [e for e in res_json.edges if e.edge_type == "data_flow"]
    assert len(json_flows) == 1
    assert json_flows[0].evidence.ref.endswith("#ln-1")
    assert any(e.edge_type == "contains" for e in res_json.edges)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("document.json", json_bytes)
    res_zip = parse_artifact_bytes(filename="board.lucid", content=buf.getvalue(), kind="diagram")
    assert res_zip.format == "lucidchart"
    assert len([e for e in res_zip.edges if e.edge_type == "data_flow"]) == 1

    res_csv = parse_lucidchart_bytes(
        filename="export.csv", content=LUCID_CSV_FIXTURE.encode("utf-8")
    )
    assert res_csv.format == "lucidchart"
    nodes_csv = {n.stable_identity: n for n in res_csv.nodes}
    assert nodes_csv["1"].node_type == "trust_boundary"
    assert nodes_csv["2"].parent_identity == "1"
    assert nodes_csv["3"].node_type == "datastore"
    assert len(res_csv.unresolved) == 1
    assert res_csv.unresolved[0].element_id == "4"
    assert len([e for e in res_csv.edges if e.edge_type == "data_flow"]) == 1

    # Negative validation cases (empty, missing document.json, bad CSV headers, bad JSON)
    with pytest.raises(ValidationError):
        parse_lucidchart_bytes(filename="empty.lucid.json", content=b"")
    with pytest.raises(ValidationError):
        parse_lucidchart_bytes(filename="bad.json", content=b"{invalid json")
    with pytest.raises(ValidationError):
        parse_lucidchart_bytes(filename="list.json", content=b"[]")
    with pytest.raises(ValidationError):
        parse_lucidchart_bytes(filename="no_shapes.json", content=b'{"title": "blank"}')
    with pytest.raises(ValidationError):
        parse_lucidchart_bytes(filename="bad.csv", content=b"ColA,ColB\n1,2\n")
    empty_zip = io.BytesIO()
    with zipfile.ZipFile(empty_zip, "w") as zf:
        zf.writestr("readme.txt", "no document")
    with pytest.raises(ValidationError):
        parse_lucidchart_bytes(filename="missing_doc.lucid", content=empty_zip.getvalue())
    with pytest.raises(ValidationError):
        parse_visio_bytes(filename="bad.vdx", content=b"<OtherRoot/>")
    no_pages_zip = io.BytesIO()
    with zipfile.ZipFile(no_pages_zip, "w") as zf:
        zf.writestr("visio/document.xml", "<VisioDocument/>")
    with pytest.raises(ValidationError):
        parse_visio_bytes(filename="nopages.vsdx", content=no_pages_zip.getvalue())
