"""Rich threat model report generators (PDF, DOCX, Markdown) & P-REPORT-SUMMARY (FR-O-4).

Requirements: FR-O-4, FR-O-9, FR-L-3, FR-L-4, AGENTS.md Rules 1, 2, 7.
Every generated report states unconfirmed-model labels, 360 layer coverage (explicitly
listing not-assessed layers), model assumptions, and per-threat evidence.
"""

from __future__ import annotations

import html
import io
import json
import textwrap
import uuid
import zipfile
import zlib
from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from tmp.core.common.exceptions import ServiceUnavailableError
from tmp.core.common.redaction import Redactor
from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.llm.prompts import DataBlock
from tmp.core.model.enums import Layer
from tmp.outputs.exporters import ExportBundleMetadata, ExportThreatRow

_REPORT_REDACTOR = Redactor()


class CoverageLayerEntry(BaseModel):
    """Per-layer 360 coverage summary row for reports."""

    model_config = ConfigDict(frozen=True)

    layer: Layer
    status: str  # covered | partial | not_assessed
    threat_count: int = 0
    evidence_count: int = 0


class AssumptionSummaryRow(BaseModel):
    """Assumption register entry surfaced inside reports."""

    model_config = ConfigDict(frozen=True)

    text: str
    status: str
    fact_key: str | None = None


class ReportExecutiveSummary(BaseModel):
    """Executive summary payload matching P-REPORT-SUMMARY schema."""

    model_config = ConfigDict(frozen=True)

    summary: str
    key_risks: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class ReportBranding(BaseModel):
    """Sanitized tenant template branding rendered into MD, DOCX & PDF reports (FR-O-8)."""

    model_config = ConfigDict(frozen=True)

    organization_name: str = "Threat Modeling Platform"
    report_title_prefix: str = ""
    header_text: str = ""
    footer_text: str = ""
    classification_label: str = ""
    accent_color: str = "#1F4E79"


class ReportBundle(BaseModel):
    """Complete redacted dataset rendered into Markdown, DOCX, and PDF reports."""

    model_config = ConfigDict(frozen=True)

    meta: ExportBundleMetadata
    summary: ReportExecutiveSummary
    coverage_layers: list[CoverageLayerEntry] = Field(default_factory=list)
    assumptions: list[AssumptionSummaryRow] = Field(default_factory=list)
    threats: list[ExportThreatRow] = Field(default_factory=list)
    branding: ReportBranding | None = None


def _clean(text: str) -> str:
    return _REPORT_REDACTOR.redact(text).text


def _clean_row(row: ExportThreatRow) -> ExportThreatRow:
    return row.model_copy(
        update={
            "threat_key": _clean(row.threat_key),
            "title": _clean(row.title),
            "scenario": _clean(row.scenario),
            "controls": [_clean(c) for c in row.controls],
            "tags": [_clean(t) for t in row.tags],
            "evidence_refs": [_clean(e) for e in row.evidence_refs],
        }
    )


def _sanitize_bundle(bundle: ReportBundle) -> ReportBundle:
    meta = bundle.meta.model_copy(
        update={
            "project_name": _clean(bundle.meta.project_name),
            "version_label": _clean(bundle.meta.version_label)
            if bundle.meta.version_label
            else None,
        }
    )
    summary = ReportExecutiveSummary(
        summary=_clean(bundle.summary.summary),
        key_risks=[_clean(r) for r in bundle.summary.key_risks],
        limitations=[_clean(lim) for lim in bundle.summary.limitations],
    )
    assumptions = [a.model_copy(update={"text": _clean(a.text)}) for a in bundle.assumptions]
    threats = [_clean_row(t) for t in bundle.threats]
    branding = (
        ReportBranding(
            organization_name=_clean(bundle.branding.organization_name),
            report_title_prefix=_clean(bundle.branding.report_title_prefix),
            header_text=_clean(bundle.branding.header_text),
            footer_text=_clean(bundle.branding.footer_text),
            classification_label=_clean(bundle.branding.classification_label),
            accent_color=bundle.branding.accent_color,
        )
        if bundle.branding is not None
        else None
    )
    return ReportBundle(
        meta=meta,
        summary=summary,
        coverage_layers=list(bundle.coverage_layers),
        assumptions=assumptions,
        threats=threats,
        branding=branding,
    )


def build_deterministic_report_summary(
    *,
    meta: ExportBundleMetadata,
    rows: Sequence[ExportThreatRow],
    coverage_layers: Sequence[CoverageLayerEntry],
    assumptions: Sequence[AssumptionSummaryRow],
) -> ReportExecutiveSummary:
    """Build deterministic summary always stating unconfirmed & not-assessed status."""
    unconfirmed = meta.unconfirmed_model or not meta.is_confirmed
    not_assessed = [c.layer.value for c in coverage_layers if c.status == "not_assessed"]
    high_crit = [
        r
        for r in rows
        if (r.residual_risk or r.risk_level)
        and str((r.residual_risk or r.risk_level).value) in {"critical", "high"}  # type: ignore[union-attr]
    ]
    parts: list[str] = [
        f"Threat model assessment for {_clean(meta.project_name)} identified {len(rows)} threat(s) "
        f"({len(high_crit)} high/critical) across {meta.assessed_layers}/{meta.total_layers} "
        f"assessed layers (completeness {round(meta.completeness_score, 4)})."
    ]
    if unconfirmed:
        parts.append("UNCONFIRMED MODEL: assumptions or facts remain unconfirmed.")
    if not_assessed:
        parts.append(f"Not assessed layers: {', '.join(not_assessed)}.")

    key_risks: list[str] = []
    for r in rows[:5]:
        sev = r.residual_risk or r.risk_level
        sev_label = sev.value if sev is not None else "unscored"
        key_risks.append(f"{_clean(r.threat_key)}: {_clean(r.title)} ({sev_label})")
    limitations: list[str] = []
    if unconfirmed:
        limitations.append(
            "UNCONFIRMED MODEL: confirmation gate has unconfirmed assumptions or was skipped."
        )
    if not_assessed:
        limitations.append(
            "The following layers are not assessed (insufficient evidence): "
            + ", ".join(not_assessed)
        )
    if assumptions:
        limitations.append(
            f"{len(assumptions)} model assumption(s) recorded and subject to analyst review."
        )
    if not limitations:
        limitations.append("All architectural layers evaluated with evidence-backed facts.")

    return ReportExecutiveSummary(
        summary=" ".join(parts),
        key_risks=key_risks,
        limitations=limitations,
    )


def generate_report_summary_with_gateway(
    *,
    meta: ExportBundleMetadata,
    rows: Sequence[ExportThreatRow],
    coverage_layers: Sequence[CoverageLayerEntry],
    assumptions: Sequence[AssumptionSummaryRow],
    gateway: LLMGateway | None,
    run_id: uuid.UUID | None = None,
    session: Session | None = None,
) -> ReportExecutiveSummary:
    """Invoke P-REPORT-SUMMARY through LLMGateway and enforce unconfirmed/not-assessed labels."""
    fallback = build_deterministic_report_summary(
        meta=meta,
        rows=rows,
        coverage_layers=coverage_layers,
        assumptions=assumptions,
    )
    if gateway is None:
        return fallback

    not_assessed = [c.layer.value for c in coverage_layers if c.status == "not_assessed"]
    unconfirmed = meta.unconfirmed_model or not meta.is_confirmed
    counts_payload = {
        "total_threats": len(rows),
        "verified": meta.verified_count,
        "plausible": meta.plausible_count,
        "needs_info": meta.needs_info_count,
        "completeness_score": round(meta.completeness_score, 4),
        "assessed_layers": meta.assessed_layers,
        "total_layers": meta.total_layers,
    }
    top_threats_payload = [
        {
            "threat_key": _clean(r.threat_key),
            "title": _clean(r.title),
            "risk_level": r.risk_level.value if r.risk_level else None,
            "state": r.state.value,
        }
        for r in rows[:8]
    ]
    coverage_payload = {
        "layers": [c.model_dump(mode="json") for c in coverage_layers],
        "not_assessed_layers": not_assessed,
    }
    assumptions_payload = [a.model_dump(mode="json") for a in assumptions[:10]]
    labels_payload = {
        "is_confirmed": meta.is_confirmed,
        "unconfirmed_model": unconfirmed,
        "project_name": _clean(meta.project_name),
        "model_version_id": str(meta.version_id),
    }

    try:
        outcome = gateway.invoke(
            GatewayRequest(
                prompt_id="P-REPORT-SUMMARY",
                prompt_version="v1",
                variables={
                    "counts_json": json.dumps(counts_payload, sort_keys=True),
                    "top_threats_json": json.dumps(top_threats_payload, sort_keys=True),
                    "coverage_json": json.dumps(coverage_payload, sort_keys=True),
                    "assumptions_json": json.dumps(assumptions_payload, sort_keys=True),
                    "labels_json": json.dumps(labels_payload, sort_keys=True),
                },
                data_blocks=[
                    DataBlock(
                        kind="document",
                        ref=f"version:{meta.version_id}",
                        content=json.dumps(top_threats_payload, sort_keys=True),
                    )
                ],
                run_id=run_id,
                stage="reporting",
            ),
            session=session,
        )
    except ServiceUnavailableError:
        return fallback

    if outcome.status != "ok":
        return fallback

    raw_sum = _clean(str(outcome.data.get("summary") or fallback.summary))
    raw_risks = [_clean(str(x)) for x in (outcome.data.get("key_risks") or []) if str(x).strip()]
    raw_lims = [_clean(str(x)) for x in (outcome.data.get("limitations") or []) if str(x).strip()]

    # Enforce mandatory unconfirmed and not-assessed disclosures deterministically
    if unconfirmed and "UNCONFIRMED MODEL" not in raw_sum.upper():
        raw_sum = f"UNCONFIRMED MODEL: {raw_sum}"
    if unconfirmed and not any("UNCONFIRMED MODEL" in lm.upper() for lm in raw_lims):
        raw_lims.insert(0, "UNCONFIRMED MODEL: assumptions or facts remain unconfirmed.")
    if not_assessed:
        joined = ", ".join(not_assessed)
        combined = (raw_sum + " " + " ".join(raw_lims)).lower()
        if "not assessed" not in combined:
            raw_lims.append(f"Not assessed layers: {joined}")

    return ReportExecutiveSummary(
        summary=raw_sum,
        key_risks=raw_risks or fallback.key_risks,
        limitations=raw_lims or fallback.limitations,
    )


def _format_layer_status(status: str) -> str:
    if status == "not_assessed":
        return "not assessed"
    return status


def render_rich_markdown_report(bundle: ReportBundle) -> tuple[bytes, str, str]:
    """Render comprehensive Markdown report with summary, 360 coverage, assumptions & evidence."""
    b = _sanitize_bundle(bundle)
    meta = b.meta
    unconfirmed = meta.unconfirmed_model or not meta.is_confirmed
    title_prefix = (
        f"{b.branding.report_title_prefix} "
        if b.branding and b.branding.report_title_prefix
        else ""
    )
    lines: list[str] = [
        f"# {title_prefix}Threat Model Report — {meta.project_name}",
        "",
    ]
    if b.branding:
        lines.append(f"**Organization:** {b.branding.organization_name}")
        if b.branding.classification_label:
            lines.append(f"**Classification:** `{b.branding.classification_label}`")
        if b.branding.header_text:
            lines.append(f"> {b.branding.header_text}")
        lines.append("")
    if unconfirmed:
        lines.extend(
            [
                "> **WARNING — UNCONFIRMED MODEL: Draft model assumptions/facts remain unconfirmed "
                "or skipped gate; treat exported findings accordingly.**",
                "",
            ]
        )

    lines.extend(
        [
            "## Export Metadata",
            "",
            f"- **Project:** `{meta.project_name}` (`{meta.project_id}`)",
            f"- **Model Version:** `{meta.version_id}` ({meta.version_label or 'unlabeled'})",
            f"- **Run ID:** `{meta.run_id}`" if meta.run_id else "- **Run ID:** `none`",
            f"- **Confirmed Model:** `{'yes' if meta.is_confirmed else 'no'}` "
            f"(`unconfirmed_model={str(unconfirmed).lower()}`)",
            f"- **Completeness Score:** `{round(meta.completeness_score, 4)}` "
            f"({meta.assessed_layers}/{meta.total_layers} layers assessed)",
            f"- **Confidence Summary:** min={meta.min_confidence}, avg={meta.avg_confidence}, "
            f"max={meta.max_confidence} (verified={meta.verified_count}, "
            f"plausible={meta.plausible_count}, needs_info={meta.needs_info_count})",
            f"- **Exported At:** `{meta.exported_at.isoformat()}`",
            "",
            "## Executive Summary",
            "",
            b.summary.summary,
            "",
            "### Key Risks",
            "",
        ]
    )
    for kr in b.summary.key_risks or ["None recorded."]:
        lines.append(f"- {kr}")
    lines.extend(["", "### Limitations & Model Status", ""])
    for lim in b.summary.limitations or ["None."]:
        lines.append(f"- {lim}")

    lines.extend(
        [
            "",
            "## 360 Coverage Matrix",
            "",
            "| Layer | Status | Threats | Evidence Items |",
            "|---|---|---:|---:|",
        ]
    )
    for cov in b.coverage_layers:
        lines.append(
            f"| `{cov.layer.value}` | `{_format_layer_status(cov.status)}` | "
            f"{cov.threat_count} | {cov.evidence_count} |"
        )
    not_assessed = [c.layer.value for c in b.coverage_layers if c.status == "not_assessed"]
    if not_assessed:
        lines.extend(["", f"- **Not assessed layers:** {', '.join(not_assessed)}"])

    lines.extend(["", "## Model Assumptions", ""])
    if b.assumptions:
        for idx, asm in enumerate(b.assumptions, start=1):
            fk = f" (`{asm.fact_key}`)" if asm.fact_key else ""
            lines.append(f"{idx}. [{asm.status}]{fk} {asm.text}")
    else:
        lines.append("- None recorded.")

    lines.extend(
        [
            "",
            "## Threat Register Summary",
            "",
            "| Key | Title | Layer | State | Verification | Confidence | Risk | Residual |",
            "|---|---|---|---|---|---:|---|---|",
        ]
    )
    for r in b.threats:
        safe_title = r.title.replace("|", "\\|").replace("\n", " ")
        risk_lbl = r.risk_level.value if r.risk_level else "unscored"
        res_lbl = r.residual_risk.value if r.residual_risk else risk_lbl
        lines.append(
            f"| `{r.threat_key}` | {safe_title} | `{r.layer.value}` | `{r.state.value}` | "
            f"`{r.verification.value}` | {r.confidence:.2f} | `{risk_lbl}` | `{res_lbl}` |"
        )
    lines.append("")
    for r in b.threats:
        lines.extend(
            [
                f"### {r.threat_key}: {r.title}",
                "",
                r.scenario,
                "",
                f"- **Controls:** {', '.join(r.controls) if r.controls else 'none'}",
                f"- **Tags:** {', '.join(r.tags) if r.tags else 'none'}",
                f"- **Evidence:** {', '.join(r.evidence_refs) if r.evidence_refs else 'none'}",
                "",
            ]
        )

    if b.branding and b.branding.footer_text:
        lines.extend(["---", "", f"_{b.branding.footer_text}_", ""])

    return "\n".join(lines).encode("utf-8"), "text/markdown; charset=utf-8", "md"


def _report_text_lines(bundle: ReportBundle) -> list[tuple[str, bool]]:
    """Build ordered `(text, is_heading)` lines shared across DOCX and PDF renderers."""
    b = _sanitize_bundle(bundle)
    meta = b.meta
    unconfirmed = meta.unconfirmed_model or not meta.is_confirmed
    title_prefix = (
        f"{b.branding.report_title_prefix} "
        if b.branding and b.branding.report_title_prefix
        else ""
    )
    out: list[tuple[str, bool]] = [
        (f"{title_prefix}Threat Model Report - {meta.project_name}", True),
    ]
    if b.branding:
        out.append((f"Organization: {b.branding.organization_name}", False))
        if b.branding.classification_label:
            out.append((f"Classification: {b.branding.classification_label}", False))
        if b.branding.header_text:
            out.append((b.branding.header_text, False))
    if unconfirmed:
        out.append(
            (
                "WARNING - UNCONFIRMED MODEL: Draft model assumptions or facts remain unconfirmed; "
                "treat findings accordingly.",
                True,
            )
        )
    out.extend(
        [
            (f"Project ID: {meta.project_id}", False),
            (f"Model Version: {meta.version_id} ({meta.version_label or 'unlabeled'})", False),
            (f"Run ID: {meta.run_id or 'none'}", False),
            (
                f"Completeness: {round(meta.completeness_score, 4)} "
                f"({meta.assessed_layers}/{meta.total_layers} layers assessed)",
                False,
            ),
            (
                f"Confidence: min={meta.min_confidence}, avg={meta.avg_confidence}, "
                f"max={meta.max_confidence} (verified={meta.verified_count}, "
                f"plausible={meta.plausible_count}, needs_info={meta.needs_info_count})",
                False,
            ),
            ("Executive Summary", True),
            (b.summary.summary, False),
        ]
    )
    for kr in b.summary.key_risks:
        out.append((f"* Risk: {kr}", False))
    for lim in b.summary.limitations:
        out.append((f"* Limitation: {lim}", False))

    out.append(("360 Coverage Matrix", True))
    for cov in b.coverage_layers:
        out.append(
            (
                f"- {cov.layer.value}: {_format_layer_status(cov.status)} "
                f"(threats={cov.threat_count}, evidence={cov.evidence_count})",
                False,
            )
        )

    out.append(("Model Assumptions", True))
    if b.assumptions:
        for asm in b.assumptions:
            fk = f" [{asm.fact_key}]" if asm.fact_key else ""
            out.append((f"- ({asm.status}){fk} {asm.text}", False))
    else:
        out.append(("- None recorded.", False))

    out.append(("Threats & Evidence", True))
    for r in b.threats:
        sev = r.residual_risk or r.risk_level
        risk_lbl = sev.value if sev is not None else "unscored"
        out.append((f"{r.threat_key}: {r.title} [{risk_lbl} / {r.state.value}]", True))
        out.append((r.scenario, False))
        out.append((f"Controls: {', '.join(r.controls) if r.controls else 'none'}", False))
        out.append(
            (f"Evidence: {', '.join(r.evidence_refs) if r.evidence_refs else 'none'}", False)
        )

    if b.branding and b.branding.footer_text:
        out.append((b.branding.footer_text, False))

    return out


def render_docx_report(bundle: ReportBundle) -> tuple[bytes, str, str]:
    """Render standalone valid OOXML Word (.docx) report extractable by Step 22 (FR-O-4)."""
    paragraphs_xml: list[str] = []
    for text, is_heading in _report_text_lines(bundle):
        esc = html.escape(text, quote=True)
        if is_heading:
            paragraphs_xml.append(
                f'<w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr>'
                f'<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">{esc}</w:t></w:r></w:p>'
            )
        else:
            paragraphs_xml.append(f'<w:p><w:r><w:t xml:space="preserve">{esc}</w:t></w:r></w:p>')

    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{''.join(paragraphs_xml)}<w:sectPr/></w:body>"
        "</w:document>"
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" '
        'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        "</Relationships>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types.encode("utf-8"))
        zf.writestr("_rels/.rels", rels.encode("utf-8"))
        zf.writestr("word/document.xml", doc_xml.encode("utf-8"))

    return (
        buf.getvalue(),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "docx",
    )


def _pdf_safe_latin1(text: str) -> str:
    normalized = (
        text.replace("\u2014", "--")
        .replace("\u2013", "-")
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2192", "->")
    )
    return normalized.encode("latin-1", errors="replace").decode("latin-1")


def _pdf_escape_literal(text: str) -> str:
    safe = _pdf_safe_latin1(text)
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_pdf_report(bundle: ReportBundle) -> tuple[bytes, str, str]:
    """Render standalone valid PDF 1.4 report extractable via FlateDecode BT/ET text (FR-O-4)."""
    wrapped_lines: list[tuple[str, bool]] = []
    for raw_text, is_heading in _report_text_lines(bundle):
        chunks = textwrap.wrap(raw_text, width=84) or [""]
        for idx, chunk in enumerate(chunks):
            wrapped_lines.append((chunk, is_heading and idx == 0))

    lines_per_page = 46
    pages_lines: list[list[tuple[str, bool]]] = [
        wrapped_lines[i : i + lines_per_page]
        for i in range(0, max(1, len(wrapped_lines)), lines_per_page)
    ]

    # Build PDF objects: 1=Catalog, 2=Pages, 3=FontRegular(F1), 4=FontBold(F2),
    # then for each page i: content obj & page obj.
    objects: list[bytes] = []
    # Placeholders updated once page object ids are known
    page_obj_ids: list[int] = []
    page_pairs: list[tuple[bytes, int]] = []  # (compressed stream, page_num)

    first_dynamic_id = 5
    for idx, page_items in enumerate(pages_lines):
        content_cmds: list[str] = ["BT"]
        y = 748
        for line_txt, bold in page_items:
            font_ref = "F2" if bold else "F1"
            font_sz = 11 if bold else 10
            content_cmds.append(f"/{font_ref} {font_sz} Tf")
            content_cmds.append(f"1 0 0 1 48 {y} Tm")
            content_cmds.append(f"({_pdf_escape_literal(line_txt)}) Tj")
            y -= 15
        content_cmds.append("/F1 8 Tf")
        content_cmds.append("1 0 0 1 48 28 Tm")
        content_cmds.append(f"(Page {idx + 1} of {len(pages_lines)}) Tj")
        content_cmds.append("ET")
        compressed = zlib.compress("\n".join(content_cmds).encode("latin-1"))
        content_id = first_dynamic_id + idx * 2
        page_id = content_id + 1
        page_obj_ids.append(page_id)
        page_pairs.append((compressed, content_id))

    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    objects.append(
        (
            f"2 0 obj\n<< /Type /Pages /Kids [{kids_str}] /Count {len(page_obj_ids)} >>\nendobj\n"
        ).encode("ascii")
    )
    objects.append(
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 "
        b"/BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n"
    )
    objects.append(
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 "
        b"/BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n"
    )

    for compressed, content_id in page_pairs:
        page_id = content_id + 1
        stream_header = (
            f"{content_id} 0 obj\n<< /Length {len(compressed)} /Filter /FlateDecode >>\nstream\n"
        ).encode("ascii")
        stream_footer = b"\nendstream\nendobj\n"
        objects.append(stream_header + compressed + stream_footer)
        page_obj = (
            f"{page_id} 0 obj\n"
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_id} 0 R >>\nendobj\n"
        ).encode("ascii")
        objects.append(page_obj)

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj_bytes in objects:
        offsets.append(len(out))
        out.extend(obj_bytes)

    xref_pos = len(out)
    total_objs = len(objects) + 1
    out.extend(f"xref\n0 {total_objs}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {total_objs} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out), "application/pdf", "pdf"
