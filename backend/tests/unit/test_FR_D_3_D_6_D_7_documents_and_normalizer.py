"""Step 22 TDD unit tests for FR-D-3, FR-D-6, FR-D-7 (documents, P-DOC-EXTRACT, normalizer, MVM).

Requirements: FR-D-3, FR-D-6, FR-D-7, FR-M-1, FR-M-2.
Accept checks (11-BUILD-PLAN.md Step 22):
- Document text extraction (`md`, `txt`, `docx`, `pdf` text), `P-DOC-EXTRACT`.
- Normalizer proposes boundaries & flow attributes as assumptions.
- Minimum-viable-model check & gap questions.
- Every extracted item has an evidence passage; inferred items appear in assumption register.
"""

from __future__ import annotations

import io
import json
import uuid
import zipfile
import zlib

import pytest

from tmp.core.common.config import AppSettings, LLMJobClassConfig, LLMSettings, load_settings
from tmp.core.common.exceptions import ValidationError
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.entities import Edge, Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.core.model.provenance import EvidenceInput
from tmp.ingestion.artifacts.documents import (
    extract_document_passages,
    run_document_extraction,
)
from tmp.ingestion.artifacts.normalizer import evaluate_mvm, plan_normalizer_proposals

SYNTHETIC_SECRET = "AKIA" + "IOSFODNN7EXAMPLE"


class _FakeProvider:
    def __init__(self, responses: list[ProviderResponse]) -> None:
        self._responses = list(responses)
        self.requests: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.requests.append(request)
        if not self._responses:
            return ProviderResponse(content="{}", tokens_in=5, tokens_out=5)
        return self._responses.pop(0)


def _test_settings() -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                vision_confidence_cap=0.5,
                providers=[
                    {
                        "name": "primary",
                        "kind": "openai_compatible",
                        "api_base": "http://localhost:11434/v1",
                        "redaction_required": True,
                    }
                ],
                job_classes={
                    "extraction": LLMJobClassConfig(
                        provider="primary",
                        model="test-extract",
                        max_tokens=2000,
                        temperature=0.0,
                    )
                },
            )
        }
    )


def _make_docx_bytes(paragraphs: list[str]) -> bytes:
    buf = io.BytesIO()
    para_xml = "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs)
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{para_xml}</w:body></w:document>"
    )
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/contentTypes"></Types>',
        )
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


def _make_minimal_pdf_bytes(lines: list[str], *, compress: bool = True) -> bytes:
    text_ops = ["BT", "/F1 12 Tf", "72 720 Td"]
    for idx, line in enumerate(lines):
        escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        if idx > 0:
            text_ops.append("0 -16 Td")
        text_ops.append(f"({escaped}) Tj")
    text_ops.append("ET")
    stream_bytes = "\n".join(text_ops).encode("latin-1")
    if compress:
        stream_bytes = zlib.compress(stream_bytes)
        stream_dict = f"<< /Length {len(stream_bytes)} /Filter /FlateDecode >>"
    else:
        stream_dict = f"<< /Length {len(stream_bytes)} >>"

    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>\nendobj\n",
        (
            b"4 0 obj\n"
            + stream_dict.encode("ascii")
            + b"\nstream\n"
            + stream_bytes
            + b"\nendstream\nendobj\n"
        ),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)


def test_FR_D_3_extracts_passages_from_md_txt_docx_and_pdf_with_locations() -> None:
    """FR-D-3: Extract bounded passage text with location ranges from md, txt, docx, and pdf."""
    md_text = (
        b"# Checkout Service Architecture\n\n"
        b"Retail Customers authenticate via OIDC and submit orders to Payments API.\n\n"
        b"## Data Storage\n\n"
        b"Payments API persists card tokens and PII emails into Ledger Postgres DB.\n"
    )
    md_passages = extract_document_passages(filename="arch.md", content=md_text)
    assert len(md_passages) >= 2
    assert md_passages[0].start_line == 1
    assert any("Payments API" in p.text for p in md_passages)

    txt_passages = extract_document_passages(
        filename="notes.txt",
        content=b"Billing Worker consumes Kafka settlement events.\n",
    )
    assert len(txt_passages) == 1
    assert txt_passages[0].start_line == 1
    assert "Billing Worker" in txt_passages[0].text

    docx_bytes = _make_docx_bytes(
        [
            "Architecture Overview",
            "API Gateway forwards HTTPS requests to Orders Service.",
            "Orders Service stores customer PII in OrdersDB.",
        ]
    )
    docx_passages = extract_document_passages(filename="design.docx", content=docx_bytes)
    assert len(docx_passages) >= 1
    combined_docx = "\n".join(p.text for p in docx_passages)
    assert "API Gateway" in combined_docx
    assert "OrdersDB" in combined_docx
    assert docx_passages[0].start_line >= 1

    pdf_bytes = _make_minimal_pdf_bytes(
        [
            "Payments Architecture Spec",
            "Gateway authenticates users with JWT and writes to Postgres.",
        ],
        compress=True,
    )
    pdf_passages = extract_document_passages(filename="spec.pdf", content=pdf_bytes)
    assert len(pdf_passages) >= 1
    assert any("Postgres" in p.text for p in pdf_passages)
    assert pdf_passages[0].page == 1

    with pytest.raises(ValidationError):
        extract_document_passages(filename="bad.pdf", content=b"NOT_A_PDF")

    with pytest.raises(ValidationError):
        extract_document_passages(filename="bad.docx", content=b"NOT_A_ZIP")


def test_FR_D_3_p_doc_extract_validates_evidence_passages_and_redacts_secrets() -> None:
    """FR-D-3: P-DOC-EXTRACT redacts secrets, caps confidence & cites passages."""
    doc_bytes = (
        "# System Design\n"
        f"Customer calls Checkout API with aws key {SYNTHETIC_SECRET}.\n"
        "Checkout API writes PII email records to Ledger DB over PGWire.\n"
    ).encode()
    passages = extract_document_passages(filename="design.md", content=doc_bytes)

    llm_payload = {
        "components": [
            {
                "name": "Checkout API",
                "type": "service",
                "technology": "FastAPI",
                "evidence_ids": ["E1"],
                "confidence": 0.99,  # Must be capped at 0.8 by gateway
            },
            {
                "name": "Ledger DB",
                "type": "datastore",
                "technology": "PostgreSQL",
                "evidence_ids": ["E1"],
                "confidence": 0.85,
            },
        ],
        "actors": [
            {"name": "Customer", "kind": "user_role", "evidence_ids": ["E1"]},
        ],
        "flows": [
            {
                "from": "Customer",
                "to": "Checkout API",
                "protocol": "HTTPS",
                "authn": "oidc",
                "data_classes": ["credentials"],
                "evidence_ids": ["E1"],
                "confidence": 0.9,
            },
            {
                "from": "Checkout API",
                "to": "Ledger DB",
                "protocol": "PGWire",
                "authn": "",
                "data_classes": ["pii"],
                "evidence_ids": ["E1"],
                "confidence": 0.8,
            },
        ],
        "boundaries": [
            {
                "name": "App VPC",
                "contains": ["Checkout API", "Ledger DB"],
                "evidence_ids": ["E1"],
            }
        ],
        "unresolved": [{"item": "WAF presence", "reason": "Not stated in passage"}],
    }
    provider = _FakeProvider(
        [ProviderResponse(content=json.dumps(llm_payload), tokens_in=100, tokens_out=80)]
    )
    res = run_document_extraction(
        filename="design.md",
        passages=passages,
        settings=_test_settings(),
        provider=provider,
    )

    # Secret must never be sent raw to the LLM provider
    assert len(provider.requests) == 1
    assert SYNTHETIC_SECRET not in provider.requests[0].user_prompt
    assert provider.requests[0].tools in (None, [])

    by_name = {n.name: n for n in res.nodes}
    assert by_name["Checkout API"].node_type == "component"
    assert by_name["Checkout API"].confidence <= 0.8
    assert by_name["Ledger DB"].node_type == "datastore"
    assert by_name["Customer"].node_type == "actor"
    assert by_name["App VPC"].node_type == "trust_boundary"

    # Every extracted item carries redacted document passage evidence
    for node in res.nodes:
        assert node.evidence.kind == "document"
        assert node.evidence.ref == "design.md"
        assert node.evidence.line_start is not None
        assert node.evidence.excerpt is not None
        assert SYNTHETIC_SECRET not in node.evidence.excerpt

    assert any(
        e.edge_type == "data_flow" and e.attrs.get("protocol") == "PGWire" for e in res.edges
    )
    assert any(f.key == "data.classes" and "pii" in f.value for f in res.facts)
    assert len(res.unresolved) >= 1


def test_FR_D_3_p_doc_extract_forged_evidence_id_falls_back_to_unknown() -> None:
    """FR-D-3 / FR-V-7: Forged evidence_ids fail gateway validation cleanly."""
    passages = extract_document_passages(
        filename="short.txt",
        content=b"Gateway routes requests to Service A.\n",
    )
    forged_payload = {
        "components": [
            {
                "name": "Service A",
                "type": "service",
                "technology": "Python",
                "evidence_ids": ["E999"],
                "confidence": 0.7,
            }
        ],
        "actors": [],
        "flows": [],
        "boundaries": [],
        "unresolved": [],
    }
    provider = _FakeProvider(
        [ProviderResponse(content=json.dumps(forged_payload), tokens_in=20, tokens_out=15)] * 4
    )
    res = run_document_extraction(
        filename="short.txt",
        passages=passages,
        settings=_test_settings(),
        provider=provider,
    )
    assert res.nodes == ()
    assert res.edges == ()
    assert len(res.unresolved) >= 1


def test_FR_D_6_normalizer_proposes_boundaries_and_flow_attrs_as_assumptions() -> None:
    """FR-D-6: Normalizer proposes missing boundaries & flow attributes as assumptions."""
    vid = uuid.uuid4()
    ev = EvidenceInput(kind="diagram", ref="arch.mmd#api", range={"element_id": "api"})
    n_actor = Node(
        id=uuid.uuid4(),
        version_id=vid,
        stable_key="actor:customer",
        type="actor",
        name="Customer",
        content_hash="h1",
        layer=Layer.APIS_INTEGRATIONS,
    )
    n_api = Node(
        id=uuid.uuid4(),
        version_id=vid,
        stable_key="component:api",
        type="component",
        name="Orders API",
        content_hash="h2",
        layer=Layer.DESIGN_CODE,
    )
    n_db = Node(
        id=uuid.uuid4(),
        version_id=vid,
        stable_key="datastore:orders_db",
        type="datastore",
        name="Orders DB",
        content_hash="h3",
        layer=Layer.DATA,
    )
    edge_user_api = Edge(
        id=uuid.uuid4(),
        version_id=vid,
        stable_key="data_flow:actor:customer->component:api",
        type="data_flow",
        src_node_id=n_actor.id,
        dst_node_id=n_api.id,
        attrs={},
        content_hash="e1",
    )
    edge_api_db = Edge(
        id=uuid.uuid4(),
        version_id=vid,
        stable_key="data_flow:component:api->datastore:orders_db",
        type="data_flow",
        src_node_id=n_api.id,
        dst_node_id=n_db.id,
        attrs={},
        content_hash="e2",
    )

    plan = plan_normalizer_proposals(
        nodes=[n_actor, n_api, n_db],
        edges=[edge_user_api, edge_api_db],
        facts=[],
        node_evidence={n_actor.id: [ev], n_api.id: [ev], n_db.id: [ev]},
        edge_evidence={edge_user_api.id: [ev], edge_api_db.id: [ev]},
    )

    boundary_keys = {b.stable_identity for b in plan.proposed_boundaries}
    assert {"internet", "app-zone", "data-zone"} <= boundary_keys
    assert len(plan.proposed_containments) >= 3
    assert len(plan.assumptions) >= 5

    # Check flow attribute proposals cover protocol, flow.authn, and data.classes
    fact_keys = {a.fact_key for a in plan.assumptions}
    assert {"flow.protocol", "flow.authn", "data.classes", "boundary.placement"} <= fact_keys

    # Normalizer MUST never falsely invent verified TLS encryption on unannotated flows
    assert not any(
        a.fact_key == "transport.encrypted" and a.value is True for a in plan.assumptions
    )
    for item in plan.assumptions:
        assert item.reason
        assert item.confidence <= 0.55
        assert len(item.evidence) >= 1


def test_FR_D_7_mvm_check_detects_missing_categories_and_generates_gap_questions() -> None:
    """FR-D-7: MVM requires components, actors, flows, and real data classes; asks otherwise."""
    vid = uuid.uuid4()
    comp_only = [
        Node(
            id=uuid.uuid4(),
            version_id=vid,
            stable_key="component:billing",
            type="component",
            name="Billing",
            content_hash="h1",
            layer=Layer.DESIGN_CODE,
        )
    ]
    incomplete = evaluate_mvm(nodes=comp_only, edges=[], facts=[])
    assert incomplete.passed is False
    assert set(incomplete.missing_categories) == {"actors", "flows", "data_classes"}
    q_keys = {q.maps_to_fact_key for q in incomplete.gap_questions}
    assert q_keys == {"mvm.actors", "mvm.flows", "mvm.data_classes"}

    # A normalizer default operational data class alone does NOT silence missing data_classes
    default_only_fact = Fact(
        id=uuid.uuid4(),
        version_id=vid,
        subject_kind="node",
        subject_id=comp_only[0].id,
        key="data.classes",
        value=["internal_operational"],
        layer=Layer.DATA,
        locked=False,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(
                type=SourceType.DETERMINISTIC, extractor="normalizer:default_data_class"
            ),
            evidence=[EvidenceInput(kind="diagram", ref="arch.mmd#billing")],
            confidence=0.3,
            status=FactStatus.PROPOSED,
        ),
    )
    still_missing_data = evaluate_mvm(
        nodes=comp_only,
        edges=[],
        facts=[default_only_fact],
    )
    assert "data_classes" in still_missing_data.missing_categories

    # Complete model satisfies all 4 MVM categories
    actor = Node(
        id=uuid.uuid4(),
        version_id=vid,
        stable_key="actor:user",
        type="actor",
        name="User",
        content_hash="h2",
        layer=Layer.APIS_INTEGRATIONS,
    )
    flow = Edge(
        id=uuid.uuid4(),
        version_id=vid,
        stable_key="data_flow:actor:user->component:billing",
        type="data_flow",
        src_node_id=actor.id,
        dst_node_id=comp_only[0].id,
        attrs={},
        content_hash="e1",
    )
    real_data_fact = Fact(
        id=uuid.uuid4(),
        version_id=vid,
        subject_kind="node",
        subject_id=comp_only[0].id,
        key="data.classes",
        value=["pii"],
        layer=Layer.DATA,
        locked=False,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="artifact:openapi"),
            evidence=[EvidenceInput(kind="document", ref="openapi.yaml")],
            confidence=0.9,
            status=FactStatus.PROPOSED,
        ),
    )
    complete = evaluate_mvm(
        nodes=[*comp_only, actor],
        edges=[flow],
        facts=[real_data_fact],
    )
    assert complete.passed is True
    assert complete.missing_categories == ()
    assert complete.gap_questions == ()


def test_FR_D_3_docx_xxe_safety_uncompressed_pdf_and_edge_cases() -> None:
    """Cover DOCX traversal/XXE rejection, uncompressed PDF hex strings & empty docs."""
    # Empty passages returns warning safely without calling LLM
    empty_res = run_document_extraction(
        filename="blank.pdf", passages=[], settings=_test_settings()
    )
    assert empty_res.nodes == ()
    assert empty_res.warnings

    # DOCX missing word/document.xml fails ValidationError
    bad_docx = io.BytesIO()
    with zipfile.ZipFile(bad_docx, "w") as zf:
        zf.writestr("other.txt", "hello")
    with pytest.raises(ValidationError):
        extract_document_passages(filename="nodoc.docx", content=bad_docx.getvalue())

    # DOCX with DOCTYPE rejected cleanly
    xxe_docx = io.BytesIO()
    with zipfile.ZipFile(xxe_docx, "w") as zf:
        zf.writestr("word/document.xml", "<!DOCTYPE foo><w:document></w:document>")
    with pytest.raises(ValidationError):
        extract_document_passages(filename="xxe.docx", content=xxe_docx.getvalue())

    # DOCX unsafe path traversal rejected cleanly
    trav_docx = io.BytesIO()
    with zipfile.ZipFile(trav_docx, "w") as zf:
        zf.writestr("../evil.xml", "bad")
    with pytest.raises(ValidationError):
        extract_document_passages(filename="trav.docx", content=trav_docx.getvalue())

    # Uncompressed PDF with hex string + image-only valid PDF returns [] passages cleanly
    uncomp_pdf = _make_minimal_pdf_bytes(
        [r"Service (Alpha)\nwrites to Redis."],
        compress=False,
    )
    p_list = extract_document_passages(filename="uncomp.pdf", content=uncomp_pdf)
    assert len(p_list) == 1
    assert "Redis" in p_list[0].text

    hex_pdf = (
        b"%PDF-1.4\n1 0 obj\n<< /Length 28 >>\nstream\n"
        b"BT <5365727669636542> Tj ET\nendstream\nendobj\n%%EOF\n"
    )
    hex_passages = extract_document_passages(filename="hex.pdf", content=hex_pdf)
    assert len(hex_passages) == 1
    assert hex_passages[0].text == "ServiceB"

    image_only_pdf = (
        b"%PDF-1.4\n1 0 obj\n<< /Length 4 >>\nstream\n\x00\x01\x02\x03\nendstream\nendobj\n%%EOF\n"
    )
    assert extract_document_passages(filename="scan.pdf", content=image_only_pdf) == []
