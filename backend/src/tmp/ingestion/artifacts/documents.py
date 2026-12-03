"""Text document passage extraction (md, txt, docx, pdf) and P-DOC-EXTRACT invocation.

Requirements: FR-D-3, FR-L-3, FR-L-4, FR-V-7, FR-M-2, AGENTS.md Rules 1, 3, 5, 6, 7.
Zero execution of uploaded files; bounded ZIP/stream decompression; XXE-safe OOXML parsing.
"""

from __future__ import annotations

import io
import posixpath
import re
import stat
import uuid
import zipfile
import zlib
from collections.abc import Sequence
from typing import Any

import defusedxml.ElementTree as DefusedET
from defusedxml import DefusedXmlException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from tmp.core.common.config import AppSettings, load_settings
from tmp.core.common.exceptions import ValidationError
from tmp.core.common.redaction import Redactor
from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.llm.prompts import DataBlock
from tmp.core.llm.providers import LLMProvider
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.core.model.provenance import EvidenceKind
from tmp.ingestion.artifacts.models import (
    DEFAULT_MAX_ARTIFACT_BYTES,
    ArtifactEvidenceSpec,
    ParsedArtifactEdge,
    ParsedArtifactFact,
    ParsedArtifactNode,
    classify_known_element_token,
    extract_flow_attributes,
    layer_for_node_type,
    validate_artifact_bytes,
)

_MAX_DOCX_XML_BYTES = 20 * 1024 * 1024
_MAX_PDF_STREAM_BYTES = 10 * 1024 * 1024
_MAX_PASSAGE_LINES = 40
_MAX_PASSAGE_CHARS = 1600
_BATCH_SIZE = 4

_W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_PDF_STREAM_RE = re.compile(rb"<<(?P<dict>.*?)>>\s*stream\r?\n(?P<data>.*?)\r?\n?endstream", re.S)
_PDF_BT_RE = re.compile(rb"BT\b(.*?)\bET", re.S)


class DocumentPassage(BaseModel):
    """One bounded text passage extracted from an uploaded architecture/design document."""

    model_config = ConfigDict(frozen=True)

    passage_id: str
    filename: str
    start_line: int
    end_line: int
    page: int | None = None
    text: str


class DocumentExtractionResult(BaseModel):
    """Canonical nodes, edges, facts, and unresolved entries extracted from one document."""

    model_config = ConfigDict(frozen=True)

    filename: str
    nodes: tuple[ParsedArtifactNode, ...] = ()
    edges: tuple[ParsedArtifactEdge, ...] = ()
    facts: tuple[ParsedArtifactFact, ...] = ()
    unresolved: tuple[dict[str, str], ...] = ()
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    warnings: tuple[str, ...] = ()
    name_to_node: dict[str, tuple[str, str]] = Field(default_factory=dict)


def _slug_identity(name: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_.-]+", "_", name.strip().lower()).strip("_")
    return cleaned or "doc_item"


def _chunk_numbered_lines(
    *,
    filename: str,
    lines: list[str],
    page: int | None = None,
    prefix: str = "P",
) -> list[DocumentPassage]:
    passages: list[DocumentPassage] = []
    start_idx = 0
    total = len(lines)
    p_num = 1
    while start_idx < total:
        # Skip leading blank lines while tracking real line numbers
        while start_idx < total and not lines[start_idx].strip():
            start_idx += 1
        if start_idx >= total:
            break

        cur_chars = 0
        end_idx = start_idx
        while end_idx < total and (end_idx - start_idx) < _MAX_PASSAGE_LINES:
            line = lines[end_idx]
            if end_idx > start_idx and (
                line.lstrip().startswith("#") or (cur_chars + len(line) + 1 > _MAX_PASSAGE_CHARS)
            ):
                break
            cur_chars += len(line) + 1
            end_idx += 1

        chunk_text = "\n".join(lines[start_idx:end_idx]).strip()
        if chunk_text:
            passages.append(
                DocumentPassage(
                    passage_id=f"{prefix}{p_num}",
                    filename=filename,
                    start_line=start_idx + 1,
                    end_line=end_idx,
                    page=page,
                    text=chunk_text,
                )
            )
            p_num += 1
        start_idx = end_idx
    return passages


def _extract_docx_paragraphs(*, filename: str, content: bytes, max_bytes: int) -> list[str]:
    if len(content) > max_bytes:
        raise ValidationError(f"Document '{filename}' exceeds max size limit")
    try:
        with zipfile.ZipFile(io.BytesIO(content), "r") as zf:
            doc_info: zipfile.ZipInfo | None = None
            for info in zf.infolist():
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ValidationError(f"DOCX archive '{filename}' contains forbidden symlink")
                norm = posixpath.normpath(info.filename.replace("\\", "/"))
                if norm.startswith(("/", "../")) or ".." in norm.split("/"):
                    raise ValidationError(f"DOCX archive '{filename}' contains unsafe path")
                if norm == "word/document.xml":
                    doc_info = info
            if doc_info is None:
                raise ValidationError(f"DOCX file '{filename}' missing word/document.xml")
            if doc_info.file_size > _MAX_DOCX_XML_BYTES:
                raise ValidationError(f"DOCX XML payload in '{filename}' exceeds limit")
            xml_bytes = zf.read(doc_info.filename)
    except zipfile.BadZipFile as exc:
        raise ValidationError(f"Invalid DOCX archive in '{filename}'") from exc

    if len(xml_bytes) > _MAX_DOCX_XML_BYTES:
        raise ValidationError(f"DOCX XML payload in '{filename}' exceeds limit")
    if b"<!DOCTYPE" in xml_bytes[:4096].upper() or b"<!ENTITY" in xml_bytes[:4096].upper():
        raise ValidationError(f"Forbidden DOCTYPE/ENTITY in DOCX '{filename}'")

    try:
        root = DefusedET.fromstring(xml_bytes, forbid_dtd=True, forbid_entities=True)
    except (DefusedXmlException, DefusedET.ParseError) as exc:
        raise ValidationError(f"Malformed OOXML document.xml in '{filename}'") from exc

    paragraphs: list[str] = []
    for p_elem in root.iter(f"{_W_NS}p"):
        parts: list[str] = []
        for elem in p_elem.iter():
            if elem.tag == f"{_W_NS}t" and elem.text:
                parts.append(elem.text)
            elif elem.tag == f"{_W_NS}tab":
                parts.append(" ")
            elif elem.tag == f"{_W_NS}br":
                parts.append("\n")
        line = " ".join("".join(parts).split())
        if line:
            paragraphs.append(line)
    return paragraphs


def _unescape_pdf_literal(raw: bytes) -> str:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b == 0x5C and i + 1 < n:  # backslash escape
            nxt = raw[i + 1]
            esc_map = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
            if nxt in esc_map:
                out.append(esc_map[nxt])
                i += 2
                continue
            if nxt in (0x28, 0x29, 0x5C):
                out.append(nxt)
                i += 2
                continue
            if 0x30 <= nxt <= 0x37:
                oct_digits = raw[i + 1 : i + 4]
                m = re.match(rb"[0-7]{1,3}", oct_digits)
                if m:
                    out.append(int(m.group(0), 8))
                    i += 1 + len(m.group(0))
                    continue
        out.append(b)
        i += 1
    return out.decode("latin-1", errors="replace")


def _extract_pdf_text_from_bt_block(block: bytes) -> list[str]:
    strings: list[str] = []
    i = 0
    n = len(block)
    while i < n:
        ch = block[i]
        if ch == 0x28:  # '(' literal string
            i += 1
            buf = bytearray()
            depth = 1
            while i < n and depth > 0:
                cur = block[i]
                if cur == 0x5C and i + 1 < n:
                    buf.append(cur)
                    buf.append(block[i + 1])
                    i += 2
                    continue
                if cur == 0x28:
                    depth += 1
                elif cur == 0x29:
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                buf.append(cur)
                i += 1
            text = _unescape_pdf_literal(bytes(buf)).strip()
            if text:
                strings.append(text)
            continue
        if ch == 0x3C and i + 1 < n and block[i + 1] != 0x3C:  # '<hex>' string
            end_hex = block.find(b">", i + 1)
            if end_hex != -1:
                hex_bytes = re.sub(rb"\s+", b"", block[i + 1 : end_hex])
                if len(hex_bytes) % 2 == 1:
                    hex_bytes += b"0"
                try:
                    raw_b = bytes.fromhex(hex_bytes.decode("ascii"))
                    if raw_b.startswith(b"\xfe\xff"):
                        decoded = raw_b[2:].decode("utf-16-be", errors="replace").strip()
                    else:
                        decoded = raw_b.decode("latin-1", errors="replace").strip()
                    if decoded:
                        strings.append(decoded)
                except ValueError:
                    pass
                i = end_hex + 1
                continue
        i += 1
    return strings


def _extract_pdf_pages(*, filename: str, content: bytes, max_bytes: int) -> list[list[str]]:
    if len(content) > max_bytes:
        raise ValidationError(f"PDF '{filename}' exceeds max size limit")
    if not content.lstrip().startswith(b"%PDF-"):
        raise ValidationError(f"File '{filename}' does not have a valid %PDF- header")

    pages: list[list[str]] = []
    for m in _PDF_STREAM_RE.finditer(content):
        dict_bytes = m.group("dict")
        stream_data = m.group("data")
        if b"/FlateDecode" in dict_bytes:
            try:
                decomp = zlib.decompressobj()
                inflated = decomp.decompress(stream_data, _MAX_PDF_STREAM_BYTES + 1)
                if len(inflated) > _MAX_PDF_STREAM_BYTES or decomp.unconsumed_tail:
                    raise ValidationError(f"PDF stream in '{filename}' exceeds safety cap")
                stream_bytes = inflated
            except zlib.error as exc:
                raise ValidationError(f"Corrupt FlateDecode PDF stream in '{filename}'") from exc
        else:
            stream_bytes = stream_data

        page_lines: list[str] = []
        for bt in _PDF_BT_RE.finditer(stream_bytes):
            page_lines.extend(_extract_pdf_text_from_bt_block(bt.group(1)))
        if page_lines:
            pages.append(page_lines)
    return pages


def extract_document_passages(
    *,
    filename: str,
    content: bytes,
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
) -> list[DocumentPassage]:
    """Extract bounded text passages with line/page locations from md, txt, docx, and pdf."""
    lower = filename.strip().lower()
    if not lower:
        raise ValidationError("Document filename must not be empty")
    if len(content) == 0:
        raise ValidationError(f"Document '{filename}' is empty")

    if lower.endswith(".docx"):
        paragraphs = _extract_docx_paragraphs(
            filename=filename, content=content, max_bytes=max_bytes
        )
        return _chunk_numbered_lines(filename=filename, lines=paragraphs)

    if lower.endswith(".pdf"):
        pages = _extract_pdf_pages(filename=filename, content=content, max_bytes=max_bytes)
        all_passages: list[DocumentPassage] = []
        for page_idx, page_lines in enumerate(pages, start=1):
            all_passages.extend(
                _chunk_numbered_lines(
                    filename=filename,
                    lines=page_lines,
                    page=page_idx,
                    prefix=f"P{page_idx}_",
                )
            )
        return all_passages

    text = validate_artifact_bytes(content, filename=filename, max_bytes=max_bytes)
    return _chunk_numbered_lines(filename=filename, lines=text.splitlines())


def _evidence_for_ids(
    *,
    ev_ids: Sequence[Any],
    batch: Sequence[DocumentPassage],
    filename: str,
    redactor: Redactor,
    evidence_kind: EvidenceKind = "document",
) -> tuple[ArtifactEvidenceSpec | None, tuple[ArtifactEvidenceSpec, ...]]:
    resolved: list[ArtifactEvidenceSpec] = []
    for raw_id in ev_ids:
        sid = str(raw_id).strip()
        if not sid.startswith("E") or not sid[1:].isdigit():
            continue
        idx = int(sid[1:]) - 1
        if idx < 0 or idx >= len(batch):
            continue
        passage = batch[idx]
        redacted_excerpt = redactor.redact(passage.text).text[:580]
        spec_path = (
            f"#/pages/{passage.page}/passages/{passage.passage_id}"
            if passage.page is not None
            else f"#/passages/{passage.passage_id}"
        )
        if evidence_kind == "diagram":
            spec_path = f"#/page-{passage.page or 1}"
        resolved.append(
            ArtifactEvidenceSpec(
                kind=evidence_kind,
                ref=filename,
                line_start=passage.start_line,
                line_end=passage.end_line,
                spec_path=spec_path,
                excerpt=redacted_excerpt,
            )
        )
    if not resolved:
        return None, ()
    return resolved[0], tuple(resolved)


def apply_extraction_payload(
    *,
    data: dict[str, Any],
    batch: Sequence[DocumentPassage],
    filename: str,
    redactor: Redactor,
    confidence_cap: float,
    extractor: str,
    evidence_kind: EvidenceKind,
    mark_vision: bool,
    nodes: list[ParsedArtifactNode],
    edges: list[ParsedArtifactEdge],
    facts: list[ParsedArtifactFact],
    unresolved: list[dict[str, str]],
    name_to_node: dict[str, tuple[str, str]],
) -> None:
    """Normalize validated P-DOC-EXTRACT / P-DIAGRAM-VISION JSON into artifact graph items."""

    def _cap(val: Any, default: float = 0.65) -> float:
        try:
            parsed = float(val)
        except (TypeError, ValueError):
            parsed = default
        return min(confidence_cap, max(0.05, parsed))

    def _vision_marker(
        node_type: str,
        ident: str,
        conf: float,
        primary_ev: ArtifactEvidenceSpec,
    ) -> None:
        if not mark_vision:
            return
        facts.append(
            ParsedArtifactFact(
                subject_kind="node",
                subject_node_type=node_type,
                subject_identity=ident,
                key="artifact.vision_extracted",
                value={"source_diagram": filename, "page": batch[0].page or 1},
                status=FactStatus.PROPOSED,
                confidence=conf,
                source_type=SourceType.LLM,
                extractor=extractor,
                layer=layer_for_node_type(node_type),
                evidence=(primary_ev,),
            )
        )

    for comp in data.get("components", []):
        if not isinstance(comp, dict):
            continue
        primary_ev, _ = _evidence_for_ids(
            ev_ids=comp.get("evidence_ids", ()),
            batch=batch,
            filename=filename,
            redactor=redactor,
            evidence_kind=evidence_kind,
        )
        cname = str(comp.get("name", "")).strip()
        if primary_ev is None or not cname:
            unresolved.append({"item": cname or "component", "reason": "missing_passage_evidence"})
            continue
        raw_type = str(comp.get("type", "")).strip()
        node_type = classify_known_element_token(raw_type) or "artifact.unresolved_shape"
        ident = _slug_identity(cname)
        conf = _cap(comp.get("confidence", 0.65))
        tech = str(comp.get("technology", "")).strip()
        attrs: dict[str, Any] = {
            "extraction_tier": "vision" if mark_vision else "llm",
            "source_document": filename,
            "raw_type": raw_type,
        }
        if mark_vision:
            attrs["vision_extracted"] = True
            attrs["requires_gate_confirmation"] = True
        if tech:
            attrs["technology"] = tech
        nodes.append(
            ParsedArtifactNode(
                stable_identity=ident,
                node_type=node_type,
                name=cname,
                layer=layer_for_node_type(node_type),
                attrs=attrs,
                evidence=primary_ev,
                confidence=conf,
            )
        )
        name_to_node[cname.lower()] = (node_type, ident)
        _vision_marker(node_type, ident, conf, primary_ev)

    for actor in data.get("actors", []):
        if not isinstance(actor, dict):
            continue
        primary_ev, _ = _evidence_for_ids(
            ev_ids=actor.get("evidence_ids", ()),
            batch=batch,
            filename=filename,
            redactor=redactor,
            evidence_kind=evidence_kind,
        )
        aname = str(actor.get("name", "")).strip()
        if primary_ev is None or not aname:
            unresolved.append({"item": aname or "actor", "reason": "missing_passage_evidence"})
            continue
        akind = str(actor.get("kind", "user_role")).strip().lower()
        node_type = (
            "external_system"
            if akind == "external_party"
            else "component"
            if akind == "service_identity"
            else "actor"
        )
        ident = _slug_identity(aname)
        conf = _cap(0.75, 0.75)
        attrs = {
            "actor_kind": akind,
            "extraction_tier": "vision" if mark_vision else "llm",
            "source_document": filename,
        }
        if mark_vision:
            attrs["vision_extracted"] = True
            attrs["requires_gate_confirmation"] = True
        nodes.append(
            ParsedArtifactNode(
                stable_identity=ident,
                node_type=node_type,
                name=aname,
                layer=layer_for_node_type(node_type),
                attrs=attrs,
                evidence=primary_ev,
                confidence=conf,
            )
        )
        name_to_node[aname.lower()] = (node_type, ident)
        _vision_marker(node_type, ident, conf, primary_ev)

    for boundary in data.get("boundaries", []):
        if not isinstance(boundary, dict):
            continue
        primary_ev, _ = _evidence_for_ids(
            ev_ids=boundary.get("evidence_ids", ()),
            batch=batch,
            filename=filename,
            redactor=redactor,
            evidence_kind=evidence_kind,
        )
        bname = str(boundary.get("name", "")).strip()
        if primary_ev is None or not bname:
            unresolved.append({"item": bname or "boundary", "reason": "missing_passage_evidence"})
            continue
        bident = _slug_identity(bname)
        bconf = _cap(0.7, 0.7)
        b_attrs: dict[str, Any] = {
            "extraction_tier": "vision" if mark_vision else "llm",
            "source_document": filename,
        }
        if mark_vision:
            b_attrs["vision_extracted"] = True
            b_attrs["requires_gate_confirmation"] = True
        nodes.append(
            ParsedArtifactNode(
                stable_identity=bident,
                node_type="trust_boundary",
                name=bname,
                layer=Layer.DEPLOYMENT_ENV,
                attrs=b_attrs,
                evidence=primary_ev,
                confidence=bconf,
            )
        )
        name_to_node[bname.lower()] = ("trust_boundary", bident)
        _vision_marker("trust_boundary", bident, bconf, primary_ev)
        for child_raw in boundary.get("contains", []):
            child_name = str(child_raw).strip()
            resolved_child = name_to_node.get(child_name.lower())
            if resolved_child is not None:
                c_type, c_ident = resolved_child
                edges.append(
                    ParsedArtifactEdge(
                        edge_type="contains",
                        src_node_type="trust_boundary",
                        src_identity=bident,
                        dst_node_type=c_type,
                        dst_identity=c_ident,
                        attrs={"source_document": filename},
                        evidence=primary_ev,
                        confidence=bconf,
                    )
                )

    for flow in data.get("flows", []):
        if not isinstance(flow, dict):
            continue
        primary_ev, ev_tuple = _evidence_for_ids(
            ev_ids=flow.get("evidence_ids", ()),
            batch=batch,
            filename=filename,
            redactor=redactor,
            evidence_kind=evidence_kind,
        )
        src_name = str(flow.get("from", "")).strip()
        dst_name = str(flow.get("to", "")).strip()
        if primary_ev is None or not src_name or not dst_name:
            unresolved.append(
                {"item": f"{src_name}->{dst_name}", "reason": "missing_passage_evidence"}
            )
            continue

        src_ref = name_to_node.get(src_name.lower()) or ("component", _slug_identity(src_name))
        dst_ref = name_to_node.get(dst_name.lower()) or ("component", _slug_identity(dst_name))
        base_conf = _cap(0.65, 0.65)
        for missing_name, missing_ref in ((src_name, src_ref), (dst_name, dst_ref)):
            if missing_name.lower() not in name_to_node:
                m_attrs: dict[str, Any] = {
                    "extraction_tier": "vision" if mark_vision else "llm",
                    "source_document": filename,
                }
                if mark_vision:
                    m_attrs["vision_extracted"] = True
                    m_attrs["requires_gate_confirmation"] = True
                nodes.append(
                    ParsedArtifactNode(
                        stable_identity=missing_ref[1],
                        node_type=missing_ref[0],
                        name=missing_name,
                        layer=layer_for_node_type(missing_ref[0]),
                        attrs=m_attrs,
                        evidence=primary_ev,
                        confidence=base_conf,
                    )
                )
                name_to_node[missing_name.lower()] = missing_ref
                _vision_marker(missing_ref[0], missing_ref[1], base_conf, primary_ev)

        conf = _cap(flow.get("confidence", 0.65))
        proto = str(flow.get("protocol", "")).strip()
        authn = str(flow.get("authn", "")).strip()
        d_classes = [
            str(dc).strip().lower() for dc in flow.get("data_classes", []) if str(dc).strip()
        ]
        flow_attrs: dict[str, Any] = {
            "extraction_tier": "vision" if mark_vision else "llm",
            "source_document": filename,
        }
        flow_attrs.update(extract_flow_attributes(proto))
        if proto:
            flow_attrs["protocol"] = proto
        if authn:
            flow_attrs["authn"] = authn
        if d_classes:
            flow_attrs["data_classes"] = d_classes

        edges.append(
            ParsedArtifactEdge(
                edge_type="data_flow",
                src_node_type=src_ref[0],
                src_identity=src_ref[1],
                dst_node_type=dst_ref[0],
                dst_identity=dst_ref[1],
                attrs=flow_attrs,
                evidence=primary_ev,
                confidence=conf,
            )
        )
        if proto:
            facts.append(
                ParsedArtifactFact(
                    subject_kind="edge",
                    edge_type="data_flow",
                    edge_src_type=src_ref[0],
                    edge_src_identity=src_ref[1],
                    edge_dst_type=dst_ref[0],
                    edge_dst_identity=dst_ref[1],
                    key="flow.protocol",
                    value=proto,
                    status=FactStatus.PROPOSED,
                    confidence=conf,
                    source_type=SourceType.LLM,
                    extractor=extractor,
                    layer=Layer.APIS_INTEGRATIONS,
                    evidence=ev_tuple,
                )
            )
        if d_classes:
            facts.append(
                ParsedArtifactFact(
                    subject_kind="node",
                    subject_node_type=dst_ref[0],
                    subject_identity=dst_ref[1],
                    key="data.classes",
                    value=d_classes,
                    status=FactStatus.PROPOSED,
                    confidence=conf,
                    source_type=SourceType.LLM,
                    extractor=extractor,
                    layer=Layer.DATA,
                    evidence=ev_tuple,
                )
            )
        if authn:
            facts.append(
                ParsedArtifactFact(
                    subject_kind="node",
                    subject_node_type=dst_ref[0],
                    subject_identity=dst_ref[1],
                    key="authn.mechanism",
                    value=authn,
                    status=FactStatus.PROPOSED,
                    confidence=conf,
                    source_type=SourceType.LLM,
                    extractor=extractor,
                    layer=Layer.IDENTITY_ACCESS,
                    evidence=ev_tuple,
                )
            )

    for u_item in data.get("unresolved", []):
        if isinstance(u_item, dict):
            unresolved.append(
                {
                    "item": str(u_item.get("item", "unknown")),
                    "reason": str(u_item.get("reason", "unresolved")),
                }
            )


def run_document_extraction(
    *,
    filename: str,
    passages: Sequence[DocumentPassage],
    settings: AppSettings | None = None,
    gateway: LLMGateway | None = None,
    provider: LLMProvider | None = None,
    session: Session | None = None,
    run_id: uuid.UUID | None = None,
) -> DocumentExtractionResult:
    """Run schema-constrained P-DOC-EXTRACT over redacted document passages (FR-D-3)."""
    if not passages:
        return DocumentExtractionResult(
            filename=filename,
            warnings=(f"No extractable text passages found in '{filename}'",),
        )

    active_settings = settings or load_settings()
    active_gw = gateway or LLMGateway(settings=active_settings, provider=provider)
    redactor = Redactor()

    nodes: list[ParsedArtifactNode] = []
    edges: list[ParsedArtifactEdge] = []
    facts: list[ParsedArtifactFact] = []
    unresolved: list[dict[str, str]] = []
    name_to_node: dict[str, tuple[str, str]] = {}
    tokens_in = 0
    tokens_out = 0
    cost_usd = 0.0

    for offset in range(0, len(passages), _BATCH_SIZE):
        batch = list(passages[offset : offset + _BATCH_SIZE])
        blocks = [
            DataBlock(
                kind="document",
                ref=filename,
                start_line=p.start_line,
                end_line=p.end_line,
                content=redactor.redact(p.text).text,
            )
            for p in batch
        ]
        outcome = active_gw.invoke(
            GatewayRequest(
                prompt_id="P-DOC-EXTRACT",
                prompt_version="v1",
                variables={},
                data_blocks=blocks,
                run_id=run_id,
                stage="extract_documents",
            ),
            session=session,
        )
        tokens_in += outcome.tokens_in
        tokens_out += outcome.tokens_out
        cost_usd += outcome.cost_usd
        data = outcome.data

        if outcome.status != "ok":
            for u in data.get("unresolved", []):
                if isinstance(u, dict):
                    unresolved.append(
                        {
                            "item": str(u.get("item", filename)),
                            "reason": str(u.get("reason", outcome.reason or "validation_failed")),
                        }
                    )
            continue

        apply_extraction_payload(
            data=data,
            batch=batch,
            filename=filename,
            redactor=redactor,
            confidence_cap=active_settings.llm.llm_confidence_cap,
            extractor="llm:P-DOC-EXTRACT",
            evidence_kind="document",
            mark_vision=False,
            nodes=nodes,
            edges=edges,
            facts=facts,
            unresolved=unresolved,
            name_to_node=name_to_node,
        )

    return DocumentExtractionResult(
        filename=filename,
        nodes=tuple(nodes),
        edges=tuple(edges),
        facts=tuple(facts),
        unresolved=tuple(unresolved),
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        cost_usd=round(cost_usd, 6),
        name_to_node=name_to_node,
    )
